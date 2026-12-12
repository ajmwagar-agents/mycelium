//! Notebook support for the Transmog CFD feature surface.
//!
//! This binary does three things and nothing else:
//!   1. Builds a canonical Transmog bent-pipe surface mesh (`transmog-fixtures`
//!      is the authority for the fine mesh; the coarse mesh uses the same
//!      generator at a lower ring/segment count).
//!   2. Emits an OBJ with named groups (`inlet`, `outlet`, `wall`) so a VFS
//!      round-trip preserves boundary patch names.
//!   3. Computes a deterministic quality report from `transmog-core::MeshData`
//!      and a real `black_book::thermal` external-convection screen.
//!
//! It does not mesh a volume, run CFD, or invent solver results. The current
//! Transmog checkout has no `transmog-mesh`/OpenFOAM writer (see
//! `docs/prime-time-gap-assessment.md`), so the report is the closest real
//! equivalent: surface-mesh topology plus deterministic quality metrics.

use std::collections::BTreeMap;
use std::f64::consts::TAU;
use std::fs;
use std::path::PathBuf;

use black_book::thermal::{convection_h, radiation_h, surface_loss, Facing, Surface, PLASTIC_EMISSIVITY};
use serde_json::{json, Value};
use transmog_core::geometry::Point3;
use transmog_core::mesh::MeshData;

const PATCHES: [&str; 3] = ["inlet", "outlet", "wall"];

#[derive(Clone, Copy, Debug)]
struct Bend {
    r: f64,
    h: f64,
    lean: f64,
    bow: f64,
}

impl Bend {
    // Same dimensions as `transmog_fixtures::build::bentpipe`.
    const FIXTURE: Self = Self { r: 4.0, h: 32.0, lean: 18.0, bow: 4.0 };

    fn center(self, s: f64) -> Point3 {
        Point3::new(self.lean * s + self.bow * 4.0 * s * (1.0 - s), 0.0, self.h * s)
    }

    fn tangent(self, s: f64) -> Point3 {
        let v = Point3::new(self.lean + self.bow * 4.0 * (1.0 - 2.0 * s), 0.0, self.h);
        v / v.length()
    }
}

/// The same construction as `transmog_fixtures::build::bentpipe`, with an
/// explicit resolution. Triangle order is fixed:
/// walls first, then the low-`s` cap, then the high-`s` cap.
fn bentpipe(rings: usize, seg: usize, bend: Bend) -> MeshData {
    let mut positions = Vec::with_capacity((rings + 1) * seg);
    for k in 0..=rings {
        let s = k as f64 / rings as f64;
        let t = bend.tangent(s);
        let u = Point3::new(0.0, 1.0, 0.0);
        let v = t.cross(u).normalize_or_zero();
        let c = bend.center(s);
        for i in 0..seg {
            let a = TAU * i as f64 / seg as f64;
            positions.push(c + (u * a.cos() + v * a.sin()) * bend.r);
        }
    }

    let seg32 = seg as u32;
    let mut triangles = Vec::new();
    for k in 0..rings as u32 {
        for i in 0..seg32 {
            let j = (i + 1) % seg32;
            let (a, b) = (k * seg32 + i, k * seg32 + j);
            let (c, d) = ((k + 1) * seg32 + i, (k + 1) * seg32 + j);
            triangles.push([a, b, d]);
            triangles.push([a, d, c]);
        }
    }
    let last = rings as u32 * seg32;
    for i in 1..seg32 - 1 {
        triangles.push([0, i + 1, i]);
        triangles.push([last, last + i, last + i + 1]);
    }

    MeshData { positions, triangles, normals: Vec::new(), unit_scale_mm: 1.0 }
}

fn tri_area(mesh: &MeshData, t: [u32; 3]) -> f64 {
    let a = mesh.positions[t[0] as usize];
    let b = mesh.positions[t[1] as usize];
    let c = mesh.positions[t[2] as usize];
    (b - a).cross(c - a).length() * 0.5
}

fn tri_centroid(mesh: &MeshData, t: [u32; 3]) -> Point3 {
    let a = mesh.positions[t[0] as usize];
    let b = mesh.positions[t[1] as usize];
    let c = mesh.positions[t[2] as usize];
    (a + b + c) / 3.0
}

fn patch_for_triangle(index: usize, rings: usize, seg: usize) -> &'static str {
    let wall = rings * seg * 2;
    if index < wall {
        PATCHES[2]
    } else {
        // The generator emits one low-s cap triangle and one high-s cap
        // triangle per fan step, so the caps alternate after the wall.
        if (index - wall) % 2 == 0 {
            PATCHES[0]
        } else {
            PATCHES[1]
        }
    }
}

struct Stats {
    vertices: usize,
    triangles: usize,
    boundary_edges: usize,
    nonmanifold_edges: usize,
    degenerate_triangles: usize,
    min_edge_mm: f64,
    max_edge_mm: f64,
    mean_edge_mm: f64,
    min_area_mm2: f64,
    max_area_mm2: f64,
    max_aspect_ratio: f64,
    volume_mm3: f64,
    surface_area_mm2: f64,
    aabb_size_mm: [f64; 3],
    content_hash: String,
    watertight: bool,
    patches: Vec<Value>,
}

fn edge_key(a: u32, b: u32) -> (u32, u32) {
    if a < b { (a, b) } else { (b, a) }
}

fn stats(mesh: &MeshData, rings: usize, seg: usize) -> Stats {
    let mut edges: BTreeMap<(u32, u32), u32> = BTreeMap::new();
    let mut min_edge = f64::INFINITY;
    let mut max_edge: f64 = 0.0;
    let mut sum_edge = 0.0;
    let mut min_area = f64::INFINITY;
    let mut max_area: f64 = 0.0;
    let mut max_aspect: f64 = 0.0;
    let mut degenerate = 0usize;

    for t in &mesh.triangles {
        let p = [
            mesh.positions[t[0] as usize],
            mesh.positions[t[1] as usize],
            mesh.positions[t[2] as usize],
        ];
        let mut lens = [0.0f64; 3];
        for i in 0..3 {
            let j = (i + 1) % 3;
            let len = (p[j] - p[i]).length();
            lens[i] = len;
            min_edge = min_edge.min(len);
            max_edge = max_edge.max(len);
            sum_edge += len;
            *edges.entry(edge_key(t[i], t[j])).or_insert(0) += 1;
        }
        let area = tri_area(mesh, *t);
        min_area = min_area.min(area);
        max_area = max_area.max(area);
        if area <= 1e-9 {
            degenerate += 1;
        } else {
            let longest = lens.iter().copied().fold(0.0f64, f64::max);
            max_aspect = max_aspect.max(longest * longest / (2.0 * area));
        }
    }

    let boundary_edges = edges.values().filter(|&&n| n == 1).count();
    let nonmanifold_edges = edges.values().filter(|&&n| n > 2).count();
    let unique_edges = edges.len();

    // Per-patch area and centroid, by the generator's stable triangle ranges.
    let mut patch_area = BTreeMap::new();
    let mut patch_centroid_sum = BTreeMap::new();
    let mut patch_count = BTreeMap::new();
    for (i, t) in mesh.triangles.iter().enumerate() {
        let name = patch_for_triangle(i, rings, seg);
        let area = tri_area(mesh, *t);
        let c = tri_centroid(mesh, *t);
        *patch_area.entry(name).or_insert(0.0f64) += area;
        let sum = patch_centroid_sum.entry(name).or_insert([0.0f64; 3]);
        sum[0] += c.x * area;
        sum[1] += c.y * area;
        sum[2] += c.z * area;
        *patch_count.entry(name).or_insert(0usize) += 1;
    }
    let mut patches = Vec::new();
    for name in PATCHES {
        let area = *patch_area.get(name).unwrap_or(&0.0);
        let sum = *patch_centroid_sum.get(name).unwrap_or(&[0.0; 3]);
        let centroid = if area > 0.0 {
            [sum[0] / area, sum[1] / area, sum[2] / area]
        } else {
            [0.0; 3]
        };
        patches.push(json!({
            "name": name,
            "triangles": *patch_count.get(name).unwrap_or(&0),
            "area_mm2": area,
            "centroid_mm": centroid,
        }));
    }

    let aabb = mesh.aabb().expect("a non-empty mesh has an AABB");
    let size = aabb.size();
    Stats {
        vertices: mesh.vertex_count(),
        triangles: mesh.triangle_count(),
        boundary_edges,
        nonmanifold_edges,
        degenerate_triangles: degenerate,
        min_edge_mm: min_edge,
        max_edge_mm: max_edge,
        mean_edge_mm: if unique_edges == 0 { 0.0 } else { sum_edge / (mesh.triangles.len() * 3) as f64 },
        min_area_mm2: min_area,
        max_area_mm2: max_area,
        max_aspect_ratio: max_aspect,
        volume_mm3: mesh.mass_properties().map_or(0.0, |p| p.volume),
        surface_area_mm2: mesh.surface_area(),
        aabb_size_mm: [size.x, size.y, size.z],
        content_hash: mesh.content_hash(),
        watertight: boundary_edges == 0 && nonmanifold_edges == 0 && degenerate == 0,
        patches,
    }
}

fn write_obj(mesh: &MeshData, rings: usize, seg: usize, path: &PathBuf) -> std::io::Result<()> {
    let mut out = String::with_capacity(mesh.positions.len() * 40 + mesh.triangles.len() * 30);
    out.push_str("# transmog-notebook-cfd canonical bent pipe\n");
    out.push_str("# units: mm; groups: inlet (low s), outlet (high s), wall\n");
    for p in &mesh.positions {
        out.push_str(&format!("v {:.9} {:.9} {:.9}\n", p.x, p.y, p.z));
    }
    let mut current = "";
    for (i, t) in mesh.triangles.iter().enumerate() {
        let g = patch_for_triangle(i, rings, seg);
        if g != current {
            current = g;
            out.push_str(&format!("g {g}\n"));
        }
        out.push_str(&format!("f {} {} {}\n", t[0] + 1, t[1] + 1, t[2] + 1));
    }
    fs::write(path, out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir: PathBuf = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "artifacts/transmog-cfd-1212".to_string())
        .into();
    fs::create_dir_all(&out_dir)?;

    let (fine_rings, fine_seg) = (48usize, 40usize);
    let (coarse_rings, coarse_seg) = (12usize, 10usize);

    // The fine mesh is the Transmog fixture itself, not a copy.
    let fine = transmog_fixtures::build_mesh("bentpipe")?;
    let coarse = bentpipe(coarse_rings, coarse_seg, Bend::FIXTURE);

    let fine_stats = stats(&fine, fine_rings, fine_seg);
    let coarse_stats = stats(&coarse, coarse_rings, coarse_seg);

    write_obj(&fine, fine_rings, fine_seg, &out_dir.join("bentpipe-fine.obj"))?;
    write_obj(&coarse, coarse_rings, coarse_seg, &out_dir.join("bentpipe-coarse.obj"))?;

    // Real black_book screen: external natural convection + linearised
    // radiation from the wall at 80 C into still 25 C air. The wall area
    // excludes the two flow caps. Characteristic length is the bend height.
    let wall_area_m2 = fine_stats
        .patches
        .iter()
        .find(|p| p["name"] == "wall")
        .and_then(|p| p["area_mm2"].as_f64())
        .unwrap_or(0.0)
        / 1_000_000.0;
    let length_m = fine_stats.aabb_size_mm[2] / 1000.0;
    let surfaces = [Surface { area_m2: wall_area_m2, facing: Facing::Vertical, length_m }];
    let q80 = surface_loss(&surfaces, PLASTIC_EMISSIVITY, 80.0, 25.0);
    let q60 = surface_loss(&surfaces, PLASTIC_EMISSIVITY, 60.0, 25.0);

    let report = json!({
        "schema": "transmog.cfd.notebook.report.v1",
        "generator": {
            "fine": "transmog_fixtures::build_mesh(\"bentpipe\") — the real Transmog fixture",
            "coarse": "transmog_fixtures::build::bentpipe construction at 12 rings x 10 segments",
            "crate": "transmog-notebook-cfd",
            "not_a_volume_mesh": true,
            "note": "The inspected Transmog checkout has no transmog-mesh crate and no OpenFOAM writer. These are surface meshes with named boundary patches, not a polyMesh."
        },
        "units": {"length": "mm", "area": "mm2", "volume": "mm3"},
        "part": {
            "class": "pipe bend (swept circular tube)",
            "dimensions_mm": {"bore_radius": Bend::FIXTURE.r, "height": Bend::FIXTURE.h, "lean": Bend::FIXTURE.lean, "bow": Bend::FIXTURE.bow},
            "patch_names": PATCHES,
        },
        "fine": {
            "resolution": {"rings": fine_rings, "segments": fine_seg},
            "vertices": fine_stats.vertices,
            "triangles": fine_stats.triangles,
            "boundary_faces": 2 * (fine_seg - 2),
            "boundary_edges": fine_stats.boundary_edges,
            "nonmanifold_edges": fine_stats.nonmanifold_edges,
            "degenerate_triangles": fine_stats.degenerate_triangles,
            "invalid_count": fine_stats.degenerate_triangles + fine_stats.nonmanifold_edges,
            "watertight": fine_stats.watertight,
            "edge_mm": {"min": fine_stats.min_edge_mm, "max": fine_stats.max_edge_mm, "mean": fine_stats.mean_edge_mm},
            "triangle_area_mm2": {"min": fine_stats.min_area_mm2, "max": fine_stats.max_area_mm2},
            "max_aspect_ratio": fine_stats.max_aspect_ratio,
            "surface_area_mm2": fine_stats.surface_area_mm2,
            "volume_mm3": fine_stats.volume_mm3,
            "aabb_size_mm": fine_stats.aabb_size_mm,
            "content_hash": fine_stats.content_hash,
            "patches": fine_stats.patches,
        },
        "coarse": {
            "resolution": {"rings": coarse_rings, "segments": coarse_seg},
            "vertices": coarse_stats.vertices,
            "triangles": coarse_stats.triangles,
            "boundary_edges": coarse_stats.boundary_edges,
            "nonmanifold_edges": coarse_stats.nonmanifold_edges,
            "degenerate_triangles": coarse_stats.degenerate_triangles,
            "invalid_count": coarse_stats.degenerate_triangles + coarse_stats.nonmanifold_edges,
            "watertight": coarse_stats.watertight,
            "edge_mm": {"min": coarse_stats.min_edge_mm, "max": coarse_stats.max_edge_mm, "mean": coarse_stats.mean_edge_mm},
            "triangle_area_mm2": {"min": coarse_stats.min_area_mm2, "max": coarse_stats.max_area_mm2},
            "max_aspect_ratio": coarse_stats.max_aspect_ratio,
            "surface_area_mm2": coarse_stats.surface_area_mm2,
            "volume_mm3": coarse_stats.volume_mm3,
            "aabb_size_mm": coarse_stats.aabb_size_mm,
            "content_hash": coarse_stats.content_hash,
            "patches": coarse_stats.patches,
        },
        "thermal_screen": {
            "source": "black_book::thermal::surface_loss (Holman simplified laminar natural convection + linearised grey-body radiation)",
            "geometry_assumption": "one vertical outer wall, end caps treated as flow boundaries and excluded",
            "wall_area_m2": wall_area_m2,
            "characteristic_length_m": length_m,
            "emissivity": PLASTIC_EMISSIVITY,
            "ambient_c": 25.0,
            "convection_h_80c_w_m2k": convection_h(Facing::Vertical, 55.0, length_m),
            "radiation_h_80c_w_m2k": radiation_h(PLASTIC_EMISSIVITY, 80.0, 25.0),
            "heat_rejected_w_at_60c": q60,
            "heat_rejected_w_at_80c": q80,
            "is_cfd_result": false,
        },
        "not_claimed": [
            "volume/tetrahedral mesh",
            "OpenFOAM polyMesh or boundary file",
            "CFD solve, pressure drop, mass flow, drag or lift",
            "mesh-independence goal delta (no real goal values exist)",
        ],
    });

    let report_path = out_dir.join("mesh-report.json");
    fs::write(&report_path, serde_json::to_string_pretty(&report)?)?;
    println!("wrote {}", report_path.display());
    println!(
        "fine: {} verts / {} tris; coarse: {} verts / {} tris; watertight fine={} coarse={}",
        fine_stats.vertices, fine_stats.triangles, coarse_stats.vertices, coarse_stats.triangles,
        fine_stats.watertight, coarse_stats.watertight
    );
    println!("thermal screen at 80 C: {:.6} W", q80);
    Ok(())
}
