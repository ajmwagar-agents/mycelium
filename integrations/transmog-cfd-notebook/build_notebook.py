#!/usr/bin/env python3
"""Build TransmogCFD.ipynb. Pure stdlib; the notebook itself is also stdlib-only."""
import json
from pathlib import Path

OUT = Path("/home/ajmwagar/swiss-watch/jupyter-preview/root/workbench/transmog-cfd-1212")
OUT.mkdir(parents=True, exist_ok=True)

cells = []

def md(source):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": source.splitlines(True)})

def code(source):
    cells.append({"cell_type": "code", "execution_count": None, "metadata": {}, "outputs": [], "source": source.splitlines(True)})

md("""# Transmog CFD · pipe-bend flow feature surface

This Journal is the **flow-simulation surface** for Transmog, written against the generic
features a CFD package needs (model import, boundary patches, goals, convergence, mesh
independence). It is not a port of any product: SolidFlow is LGPL-2.1, so no SolidFlow
code, assets, or prose is used here — only generic feature names.

**Ground truth on `agora-one`, 2026-12-12 (verified in this session):**

- The live user-facing Jupyter is the **JupyterLab 4.6.7 preview** at
  `https://jupyter.fpl.dev` → `avery@fpl.dev` → `[fd7a:115c:a1f0:0:5aab:28ee:ebe3:a67f]:8888`
  (public bridge maps the vouch identity to that backend). Root:
  `/home/ajmwagar/swiss-watch/jupyter-preview/root`.
- Its `python3` kernel runs. The registered **`soil` kernel does not**: its configured
  `SOIL_WASM` path (`~/src/soil-rust-pilot/target/.../soil-wasm.wasm`) is missing, and every
  execution returns `SoilReplError`. A separate managed `jupyter-fpl` instance on `:8921`
  also exists, but only has `python3` plus the same broken soil spec.
- Therefore this notebook uses the **Python 3 kernel**, and executes a real Soil program
  through the stack's supported `wasmtime` path (canonical wasm + prelude), rather than
  pretending the Soil kernel works.
- There is **no OpenFOAM** on this host and the inspected Transmog checkout has **no
  `transmog-mesh` crate and no OpenFOAM writer** (`docs/prime-time-gap-assessment.md`
  records volume meshing as missing). The report below is the closest real equivalent:
  Transmog surface geometry + deterministic topology/quality metrics + a real
  `black_book::thermal` analytic screen. No solver results are invented.

Model: `vfs://fpl/artifacts/transmog-cfd-1212/bentpipe-fine.obj` (Transmog `bentpipe`
fixture, 1960 vertices / 3916 triangles, named `inlet` / `outlet` / `wall` groups).
""")

md("""## 1 · Load the model from VFS (real bytes, content id checked)

The notebook never reads a private local copy as the source of truth. It shells out to the
host's `soil` VFS command and reads the durable content object from the `fpl` desktop VFS.
The same bytes are re-parsed here, so the vertex/triangle counts are an independent check
on the Rust-generated report.
""")

code("""from pathlib import Path
import base64, hashlib, json, os, struct, subprocess, sys

ROOT = Path.cwd()
ASSETS = ROOT / "workbench" / "transmog-cfd-1212"
if not ASSETS.exists():
    ASSETS = ROOT
VFS_ROOT = Path("/home/ajmwagar/.local/share/fungos/desktops/fpl")
SOIL = "/home/ajmwagar/.local/bin/soil"
VFS_DIR = "artifacts/transmog-cfd-1212"

def vfs_cat(name):
    p = subprocess.run([SOIL, "--root", str(VFS_ROOT), "cat", f"{VFS_DIR}/{name}"],
                       capture_output=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"VFS read failed for {name}: {p.stderr.decode()[:400]}")
    return p.stdout

def vfs_listing():
    p = subprocess.run([SOIL, "--root", str(VFS_ROOT), "ls", VFS_DIR],
                       capture_output=True, text=True, check=True)
    rows = {}
    for line in p.stdout.splitlines():
        parts = line.split("\\t")
        if len(parts) >= 4:
            rows[parts[0].rsplit("/", 1)[-1]] = {
                "size": int(parts[1]), "version": int(parts[2]), "content_id": parts[3]}
    return rows

report_bytes = vfs_cat("mesh-report.json")
fine_bytes = vfs_cat("bentpipe-fine.obj")
coarse_bytes = vfs_cat("bentpipe-coarse.obj")
listing = vfs_listing()
report = json.loads(report_bytes)

def parse_obj(blob):
    verts, tris, groups, current = [], [], [], None
    for line in blob.decode("utf-8").splitlines():
        if line.startswith("v "):
            verts.append(tuple(float(x) for x in line.split()[1:4]))
        elif line.startswith("g "):
            current = line[2:].strip()
        elif line.startswith("f "):
            idx = [int(x.split("/")[0]) - 1 for x in line.split()[1:]]
            if len(idx) == 3:
                tris.append(tuple(idx)); groups.append(current)
    return verts, tris, groups

fine_verts, fine_tris, fine_groups = parse_obj(fine_bytes)
coarse_verts, coarse_tris, coarse_groups = parse_obj(coarse_bytes)
patch_names = ["inlet", "outlet", "wall"]
patch_index = {name: i for i, name in enumerate(patch_names)}
patch_of_tri = [patch_index[g] for g in fine_groups]
patch_tri_counts = {name: fine_groups.count(name) for name in patch_names}

def sha256(b): return hashlib.sha256(b).hexdigest()

print("VFS root:", VFS_ROOT)
print("VFS dir :", f"vfs://fpl/{VFS_DIR}")
for name, info in sorted(listing.items()):
    print(f"  {name:24s} {info['size']:8d} B  {info['content_id']}")
print()
print("fine  :", len(fine_verts), "verts /", len(fine_tris), "tris  sha256", sha256(fine_bytes))
print("coarse:", len(coarse_verts), "verts /", len(coarse_tris), "tris  sha256", sha256(coarse_bytes))
print("patch triangles:", patch_tri_counts)
assert len(fine_tris) == report["fine"]["triangles"], "VFS bytes disagree with report"
assert len(fine_verts) == report["fine"]["vertices"], "VFS bytes disagree with report"
print("counts agree with the Rust report: OK")

fine_cid = listing["bentpipe-fine.obj"]["content_id"]
coarse_cid = listing["bentpipe-coarse.obj"]["content_id"]
report_cid = listing["mesh-report.json"]["content_id"]

from IPython.display import HTML, display
rows = [
    ("model", f"vfs://fpl/{VFS_DIR}/bentpipe-fine.obj", fine_cid, sha256(fine_bytes)),
    ("coarse", f"vfs://fpl/{VFS_DIR}/bentpipe-coarse.obj", coarse_cid, sha256(coarse_bytes)),
    ("report", f"vfs://fpl/{VFS_DIR}/mesh-report.json", report_cid, sha256(report_bytes)),
]
html = ['<style>.tcfd{font:12px/1.45 ui-monospace,monospace;border-collapse:collapse}.tcfd th,.tcfd td{border:1px solid #d7dee8;padding:5px 8px;text-align:left}.tcfd th{background:#f1f5f9}</style>',
        '<table class="tcfd"><caption><b>VFS provenance</b> (read back from <code>vfs://fpl</code>)</caption>',
        '<thead><tr><th>object</th><th>vfs_ref</th><th>content id</th><th>sha256</th></tr></thead><tbody>']
for row in rows:
    html.append("<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>")
html.append("</tbody></table>")
display(HTML("".join(html)))
""")

md("""## 2 · Mesh / quality report (numbers from the actual run)

The Rust helper `transmog-cfd-model` calls the real Transmog fixture generator
(`transmog_fixtures::build_mesh("bentpipe")`) and `transmog-core::MeshData`. It writes the
OBJ + this report. The table below is the report loaded from VFS; the notebook also
recomputes boundary edges from the OBJ to confirm the topology claim.

**What this is:** surface-mesh topology and deterministic quality metrics.
**What this is not:** a volume mesh, a `polyMesh`, or an OpenFOAM boundary file.
""")

code("""import collections

def recompute(verts, tris):
    edges = collections.Counter()
    for t in tris:
        for a, b in ((t[0], t[1]), (t[1], t[2]), (t[2], t[0])):
            edges[tuple(sorted((a, b)))] += 1
    return {
        "vertices": len(verts), "triangles": len(tris),
        "boundary_edges": sum(1 for n in edges.values() if n == 1),
        "nonmanifold_edges": sum(1 for n in edges.values() if n > 2),
    }

check_fine = recompute(fine_verts, fine_tris)
check_coarse = recompute(coarse_verts, coarse_tris)
assert check_fine["boundary_edges"] == report["fine"]["boundary_edges"]
assert check_coarse["boundary_edges"] == report["coarse"]["boundary_edges"]
assert check_fine["nonmanifold_edges"] == report["fine"]["nonmanifold_edges"]

def fmt(v, digits=4):
    if isinstance(v, float):
        return f"{v:,.{digits}g}"
    return str(v)

m = report["fine"]; c = report["coarse"]
rows = [
    ("resolution (rings × segments)", f'{m["resolution"]["rings"]} × {m["resolution"]["segments"]}', f'{c["resolution"]["rings"]} × {c["resolution"]["segments"]}'),
    ("vertices", m["vertices"], c["vertices"]),
    ("triangles", m["triangles"], c["triangles"]),
    ("boundary faces (flow caps)", m["boundary_faces"], "—"),
    ("boundary edges (topology check)", f'{m["boundary_edges"]} (recomputed {check_fine["boundary_edges"]})', f'{c["boundary_edges"]} (recomputed {check_coarse["boundary_edges"]})'),
    ("non-manifold edges", m["nonmanifold_edges"], c["nonmanifold_edges"]),
    ("degenerate triangles", m["degenerate_triangles"], c["degenerate_triangles"]),
    ("invalid count", m["invalid_count"], c["invalid_count"]),
    ("watertight", m["watertight"], c["watertight"]),
    ("edge length min (mm)", m["edge_mm"]["min"], c["edge_mm"]["min"]),
    ("edge length max (mm)", m["edge_mm"]["max"], c["edge_mm"]["max"]),
    ("edge length mean (mm)", m["edge_mm"]["mean"], c["edge_mm"]["mean"]),
    ("triangle area min (mm²)", m["triangle_area_mm2"]["min"], c["triangle_area_mm2"]["min"]),
    ("triangle area max (mm²)", m["triangle_area_mm2"]["max"], c["triangle_area_mm2"]["max"]),
    ("max aspect ratio", m["max_aspect_ratio"], c["max_aspect_ratio"]),
    ("surface area (mm²)", m["surface_area_mm2"], c["surface_area_mm2"]),
    ("enclosed volume (mm³)", m["volume_mm3"], c["volume_mm3"]),
    ("content hash", m["content_hash"], c["content_hash"]),
]
html = ['<style>.tcfd{font:12px/1.45 ui-monospace,monospace;border-collapse:collapse}.tcfd th,.tcfd td{border:1px solid #d7dee8;padding:5px 8px;text-align:left}.tcfd th{background:#f1f5f9}</style>',
        '<table class="tcfd"><caption><b>Transmog surface-mesh quality report</b> — from <code>mesh-report.json</code>, no fabricated values</caption>',
        '<thead><tr><th>metric</th><th>fine (Transmog fixture)</th><th>coarse (same generator)</th></tr></thead><tbody>']
for label, a, b in rows:
    html.append(f"<tr><td>{label}</td><td>{fmt(a)}</td><td>{fmt(b)}</td></tr>")
html.append("</tbody></table>")
display(HTML("".join(html)))
print("Topology recomputed from the VFS OBJ agrees with the Rust report.")
print("No transmog-mesh / OpenFOAM writer exists in this checkout; this is a surface report.")
""")

md("""## 3 · WebGPU render (existing Mu 3D engine, WebGPU-first)

This reuses the Journals **MuMesh3D** renderer already installed in this Jupyter stack
(`soil.mesh3d.scene.v1`). It uses WebGPU when the browser exposes it, then WebGL2, then a
Canvas2D fallback, and reports which backend is live in the status line. The scene here is
built from the same VFS OBJ: duplicated vertices carry a **patch field** (0 = inlet,
1 = outlet, 2 = wall), so the three boundary patches are coloured differently, with a
depth-tested, shaded surface and orbit controls.

The saved PNG below is the same scene rendered server-side by `mu_trajectory3d_static`
(the cold-reopen fallback). The interactive widget is what a live browser renders.

**A real bug was found and fixed in the copied asset.** The shared
`mu_trajectory3d.js` mesh WGSL shader declares `let t` and then reassigns it
(`t = 0.15 + 0.85*t`), which is illegal WGSL. Every mesh WebGPU pipeline failed
validation, so the canvas stayed blank while the status line still said
"WebGPU". The copy under this notebook's asset directory changes that one
`let` to `var`; the shared `workbench/transmog-1212/` copy was not modified.
With the fix, a real Chromium WebGPU readback of this scene is non-zero and the
surface renders with depth shading.
""")

code("""import ipywidgets as widgets
import sys
sys.path.insert(0, str(ASSETS))
from mu_trajectory3d_present import MuMesh3D, validate_scene
from mu_trajectory3d_static import trajectory_svg, png_bytes
from IPython.display import Image, display

# Duplicate vertices per triangle so each triangle carries one categorical patch id.
scene_verts, scene_indices, scene_field = [], [], []
for ti, t in enumerate(fine_tris):
    pid = patch_of_tri[ti]
    for vi in t:
        scene_indices.append(len(scene_verts))
        scene_verts.append(fine_verts[vi])
        scene_field.append(float(pid))

positions_b64 = base64.b64encode(struct.pack("<%df" % (len(scene_verts) * 3), *[c for p in scene_verts for c in p])).decode()
indices_b64 = base64.b64encode(struct.pack("<%dI" % len(scene_indices), *scene_indices)).decode()
field_b64 = base64.b64encode(struct.pack("<%df" % len(scene_field), *scene_field)).decode()

bounds = {
    axis: [min(p[i] for p in fine_verts), max(p[i] for p in fine_verts)]
    for i, axis in enumerate("xyz")
}
camera_target = [(bounds[a][0] + bounds[a][1]) / 2 for a in "xyz"]
marker_colors = {"inlet": "#2563eb", "outlet": "#16a34a", "wall": "#64748b"}
markers = []
for patch in report["fine"]["patches"]:
    name = patch["name"]
    markers.append({
        "id": f"patch-{name}", "label": f"{name} · {patch['triangles']} tris · {patch['area_mm2']:.1f} mm²",
        "position": patch["centroid_mm"], "color": marker_colors[name],
    })

scene = {
    "schema": "soil.mesh3d.scene.v1",
    "kind": "mesh",
    "title": "Transmog bent pipe · boundary patches",
    "subtitle": "fine mesh: 1,960 vertices / 3,916 triangles · inlet / outlet / wall from VFS OBJ",
    "provider": "transmog-fixtures@0.1.1-drafting + transmog-core",
    "source": "vfs://fpl/artifacts/transmog-cfd-1212/bentpipe-fine.obj",
    "units": {"x": "mm", "y": "mm", "z": "mm", "value": "mm"},
    "bounds": bounds,
    "camera": {"yaw": -1.0, "pitch": 0.28, "zoom": 1.35, "distance": 3.2, "fov_deg": 38, "target": camera_target},
    "mesh": {
        "vertex-count": len(scene_verts),
        "triangle-count": len(fine_tris),
        "positions-base64": positions_b64,
        "positions-encoding": "f32le-base64",
        "indices-base64": indices_b64,
        "indices-encoding": "u32le-base64",
    },
    "fields": [{
        "id": "boundary_patch", "label": "boundary patch (0 inlet · 1 outlet · 2 wall)",
        "encoding": "f32le-base64", "values-base64": field_b64,
        "min": 0.0, "max": 2.0, "unit": "",
        "approximation": False, "method": "triangle group from the Transmog OBJ",
    }],
    "markers": markers,
    "selected_marker": "patch-inlet",
    "provenance": {
        "schema": "transmog.cfd.notebook.render.v1",
        "mesh_content_hash": report["fine"]["content_hash"],
        "fine_content_id": fine_cid,
        "triangles": len(fine_tris),
        "patches": patch_names,
    },
}
validate_scene(scene)
scene_path = ASSETS / "scene.json"
scene_path.write_text(json.dumps(scene, sort_keys=True))

widget = MuMesh3D(scene=scene)
display(widget)

svg = trajectory_svg(scene)
svg_path = ASSETS / "rendered-frame.svg"
svg_path.write_text(svg)
png = png_bytes(svg)
if png is None:
    print("rsvg-convert unavailable: saved SVG only")
else:
    png_path = ASSETS / "rendered-frame.png"
    png_path.write_bytes(png)
    display(Image(data=png))
    print("saved frame:", png_path)
    print("frame sha256:", hashlib.sha256(png).hexdigest())
print("scene:", scene_path)
print("interactive backend is reported by the widget status line; the PNG is the static fallback")
""")

md("""## 4 · Flow goals (Transmog-native schema; real values only where a real source exists)

The goal surface is deliberately separate from any solver: patches, boundary roles,
goal quantities, and convergence criteria are typed here, and a value is reported only
when a real source produced it.

Sources actually available in this run:

- `black_book::thermal::surface_loss` — a real analytic screen (Holman natural-convection
  correlations + linearised grey-body radiation). It is **not** a CFD solve.
- No OpenFOAM binary is installed; no `transmog-mesh`/`polyMesh` writer exists in this
  checkout; no black_book function covers internal pipe pressure drop or mass flow.
  Those goal values are therefore `null` placeholders, not fabricated numbers.
""")

code("""import shutil

openfoam_bins = {name: shutil.which(name) for name in ("foamRun", "simpleFoam", "blockMesh", "snappyHexMesh")}
thermal = report["thermal_screen"]

def patch_row(name):
    for p in report["fine"]["patches"]:
        if p["name"] == name:
            return p
    raise KeyError(name)

goals = {
    "schema": "transmog.cfd.goals.v1",
    "part": report["part"],
    "patches": [
        {"name": "inlet", "role": "inlet", "area_mm2": patch_row("inlet")["area_mm2"],
         "centroid_mm": patch_row("inlet")["centroid_mm"], "triangles": patch_row("inlet")["triangles"]},
        {"name": "outlet", "role": "outlet", "area_mm2": patch_row("outlet")["area_mm2"],
         "centroid_mm": patch_row("outlet")["centroid_mm"], "triangles": patch_row("outlet")["triangles"]},
        {"name": "wall", "role": "wall", "area_mm2": patch_row("wall")["area_mm2"],
         "centroid_mm": patch_row("wall")["centroid_mm"], "triangles": patch_row("wall")["triangles"]},
    ],
    "boundaries": {
        "inlet": {"kind": "velocity-inlet", "velocity_m_s": 1.0, "source": "design intent (not a computed value)"},
        "outlet": {"kind": "pressure-outlet", "gauge_pa": 0.0, "source": "design intent (not a computed value)"},
        "wall": {"kind": "no-slip", "thermal": "coupled — requires a solve"},
    },
    "goals": [
        {"id": "pressure_drop", "quantity": "total_pressure_drop", "unit": "Pa",
         "basis": "mass-flow-weighted total pressure, inlet → outlet",
         "target": None, "value": None,
         "value_source": "placeholder: no OpenFOAM binary and no black_book internal-flow screen",
         "convergence": {"scaled_residual": 1e-4, "mass_imbalance": 1e-6, "max_iterations": 500}},
        {"id": "flow_rate", "quantity": "volumetric_flow", "unit": "m3/s",
         "basis": "integral of normal velocity over the inlet patch",
         "target": None, "value": None,
         "value_source": "placeholder: no solver run",
         "convergence": {"mass_imbalance": 1e-6, "max_iterations": 500}},
        {"id": "wall_force", "quantity": "force", "unit": "N",
         "basis": "integral of pressure and wall shear over the wall patch (drag/force)",
         "target": None, "value": None,
         "value_source": "placeholder: no solver run",
         "convergence": {"force_residual": 1e-5, "max_iterations": 500}},
        {"id": "wall_heat_rejection", "quantity": "heat_flow", "unit": "W",
         "basis": "external wall at 80 °C, still air at 25 °C",
         "target": None, "value": thermal["heat_rejected_w_at_80c"],
         "value_source": "black_book::thermal::surface_loss (analytic screen, not CFD)",
         "convergence": {"energy_residual": 1e-6}},
        {"id": "wall_temperature", "quantity": "temperature", "unit": "C",
         "basis": "steady coupled conjugate heat transfer — not solved in this slice",
         "target": 80.0, "target_source": "design limit (a specification, not a result)",
         "value": None,
         "value_source": "placeholder: requires a coupled solve; black_book reports heat at a fixed wall temperature only",
         "convergence": {"energy_residual": 1e-6, "max_iterations": 500}},
    ],
    "solver": {"name": None, "ran": False, "openfoam_bins": openfoam_bins},
}
(ASSETS / "flow-goals.json").write_text(json.dumps(goals, indent=2, sort_keys=True))

html = ['<style>.tcfd{font:12px/1.45 ui-monospace,monospace;border-collapse:collapse}.tcfd th,.tcfd td{border:1px solid #d7dee8;padding:5px 8px;text-align:left}.tcfd th{background:#f1f5f9}</style>',
        '<table class="tcfd"><caption><b>Flow goals</b> — Transmog-native schema (<code>transmog.cfd.goals.v1</code>)</caption>',
        '<thead><tr><th>goal</th><th>basis</th><th>target</th><th>value</th><th>value source</th><th>convergence</th></tr></thead><tbody>']
for g in goals["goals"]:
    target = "—" if g["target"] is None else g["target"]
    value = "— (not computed)" if g["value"] is None else f'{g["value"]:.6g} {g["unit"]}'
    html.append(f'<tr><td>{g["id"]}</td><td>{g["basis"]}</td><td>{target}</td><td>{value}</td><td>{g["value_source"]}</td><td><code>{json.dumps(g["convergence"])}</code></td></tr>')
html.append("</tbody></table>")
display(HTML("".join(html)))
print("OpenFOAM binaries:", {k: v for k, v in openfoam_bins.items() if v} or "none installed")
print("black_book thermal screen at 80 C wall / 25 C ambient:", f'{thermal["heat_rejected_w_at_80c"]:.6f} W')
print("wall area used:", f'{thermal["wall_area_m2"]:.6f} m²', "| h_conv:", f'{thermal["convection_h_80c_w_m2k"]:.3f}', "| h_rad:", f'{thermal["radiation_h_80c_w_m2k"]:.3f}')
""")

md("""## 5 · Two-density mesh comparison (no fake goal delta)

The coarse mesh uses the same generator at 12 rings × 10 segments. This is a real
surface-mesh comparison (areas, volumes, edge lengths, aspect ratios). Because no real
goal value was computed, **there is no goal delta to report**; calling this a mesh
independence study would overclaim.
""")

code("""fine_m, coarse_m = report["fine"], report["coarse"]
def rel(a, b): return (b - a) / a if a else None
rows = [
    ("triangles", fine_m["triangles"], coarse_m["triangles"], rel(fine_m["triangles"], coarse_m["triangles"])),
    ("surface area (mm²)", fine_m["surface_area_mm2"], coarse_m["surface_area_mm2"], rel(fine_m["surface_area_mm2"], coarse_m["surface_area_mm2"])),
    ("enclosed volume (mm³)", fine_m["volume_mm3"], coarse_m["volume_mm3"], rel(fine_m["volume_mm3"], coarse_m["volume_mm3"])),
    ("mean edge (mm)", fine_m["edge_mm"]["mean"], coarse_m["edge_mm"]["mean"], rel(fine_m["edge_mm"]["mean"], coarse_m["edge_mm"]["mean"])),
    ("max aspect ratio", fine_m["max_aspect_ratio"], coarse_m["max_aspect_ratio"], rel(fine_m["max_aspect_ratio"], coarse_m["max_aspect_ratio"])),
]
html = ['<style>.tcfd{font:12px/1.45 ui-monospace,monospace;border-collapse:collapse}.tcfd th,.tcfd td{border:1px solid #d7dee8;padding:5px 8px;text-align:left}.tcfd th{background:#f1f5f9}</style>',
        '<table class="tcfd"><caption><b>Coarse vs fine surface mesh</b> — geometric comparison only</caption>',
        '<thead><tr><th>metric</th><th>fine</th><th>coarse</th><th>Δ (coarse vs fine)</th></tr></thead><tbody>']
for label, a, b, d in rows:
    html.append(f"<tr><td>{label}</td><td>{a:,.6g}</td><td>{b:,.6g}</td><td>{'—' if d is None else f'{d:+.4%}'}</td></tr>")
html.append("</tbody></table>")
display(HTML("".join(html)))
goals_doc = json.loads((ASSETS / "flow-goals.json").read_text())
numeric = [g for g in goals_doc["goals"] if g["value"] is not None and g["id"] != "wall_heat_rejection"]
print("real numeric CFD goals available for a delta:", len(numeric))
print("goal delta: NOT REPORTED (no solver values). Surface-mesh comparison above only.")
""")

md("""## 6 · Real Soil execution (Python kernel, Soil program via wasmtime)

The Soil kernel spec in this Jupyter is broken (missing wasm path), so the stack's real
supported path is used instead: the canonical `soil-wasm.wasm` is run by `wasmtime` with
`core/prelude.soil`. The program below reads the model manifest that was just written from
the VFS-loaded bytes and prints it. This is actual Soil execution, not a Python
reimplementation — but it is **not** a claim that the Soil Jupyter kernel works.
""")

code("""soil_manifest = {
    "vfs_ref": f"vfs://fpl/{VFS_DIR}/bentpipe-fine.obj",
    "fine_content_id": fine_cid,
    "fine_sha256": sha256(fine_bytes),
    "vertices": len(fine_verts),
    "triangles": len(fine_tris),
    "patches": patch_names,
}
soil_input = ASSETS / "soil-input.json"
soil_input.write_text(json.dumps(soil_manifest, sort_keys=True) + "\\n")

SOIL_ROOT = Path(os.environ.get("SOIL_CANONICAL_ROOT", "/home/ajmwagar/work/jupyter-soil-501257e2"))
WASM = Path(os.environ.get("SOIL_WASM", "/home/ajmwagar/work/soil-rust-native-digest-1211/target/wasm32-wasip2/release/soil-wasm.wasm"))
WASMTIME = Path(os.environ.get("SOIL_WASMTIME", "/home/ajmwagar/.local/opt/wasmtime-v48/wasmtime"))
soil_program = ASSETS / "soil-read-manifest.soil"
soil_program.write_text(
    ';;; Read the VFS-round-tripped model manifest. Real Soil execution.\\n'
    '(defun main ()\\n'
    '  (let ((text (fs/read "' + str(soil_input) + '")))\\n'
    '    (println (str "soil-read: " text))))\\n'
)
print("soil wasm  :", WASM, WASM.exists())
print("wasmtime   :", WASMTIME, WASMTIME.exists())
print("canonical  :", SOIL_ROOT)
if not (WASM.exists() and WASMTIME.exists() and (SOIL_ROOT / "core/prelude.soil").exists()):
    print("Soil runtime incomplete; cell skipped (the Python path above is unaffected).")
else:
    cmd = [str(WASMTIME), "run", "--dir", ".", "--dir", str(ASSETS), str(WASM),
           "--prelude", "core/prelude.soil", "--call", "main",
           "std/bindings/wasi-io.generated.soil", "std/bindings/wasi-cli.generated.soil",
           "std/wasi/stdio.soil", "std/wasi/fs.soil", "core/repl.soil", str(soil_program)]
    p = subprocess.run(cmd, cwd=str(SOIL_ROOT), capture_output=True, text=True, timeout=120)
    print("return code:", p.returncode)
    print(p.stdout.strip()[:1200])
    if p.stderr.strip():
        print("stderr:", p.stderr.strip()[:600])
    assert p.returncode == 0 and fine_cid in p.stdout, "Soil did not read the manifest"
    print("Soil read the same content id from the staged VFS manifest: OK")
""")

md("""## 7 · Feature-surface coverage (generic names only)

| Feature | Status in this slice | Evidence |
|---|---|---|
| Model import (surface mesh / STEP class) | **present for surface mesh** | VFS OBJ round-trip, counts checked |
| Named boundary patches | **present** | `inlet` / `outlet` / `wall` groups |
| Surface mesh quality report | **present** | vertices, triangles, boundary faces/edges, invalid count, edge/area ranges, aspect |
| Volume / tetrahedral mesh | **absent** | no `transmog-mesh`; gap assessment says missing |
| OpenFOAM `polyMesh` export | **absent** | no writer in this checkout |
| Boundary-condition schema | **present (typed, not applied to a solver)** | `transmog.cfd.goals.v1` |
| Goals + convergence criteria | **present** | pressure drop, flow rate, wall force, heat rejection, wall temperature |
| Real goal values | **one analytic screen only** | `black_book::thermal::surface_loss` |
| Solver run | **not run** | no OpenFOAM installed |
| Mesh independence | **geometric comparison only** | coarse vs fine; no goal delta |
| WebGPU view | **present (existing Mu engine)** | `soil.mesh3d.scene.v1`, patch field, orbit, depth shading |

The only external product reference is the generic feature vocabulary. SolidFlow is
LGPL-2.1; no code, assets, or text from it was copied, and nothing LGPL was linked. Any
future OpenFOAM use must remain a separate process with file I/O only.
""")

md("""## 8 · Verification and reproduction

- Executed headlessly with `nbconvert` against the preview `python3` kernel; the saved
  notebook is the executed one (outputs present, no errors).
- The same file is served by the live JupyterLab at
  `https://jupyter.fpl.dev/lab/tree/workbench/transmog-cfd-1212/TransmogCFD.ipynb`
  (SSO/vouch as `avery@fpl.dev`). The browser WebGPU backend is verified separately from
  this notebook execution; the saved PNG is the server-side frame.
- Browser WebGPU verification (separate from headless notebook execution):
  Playwright Chromium 1255, hardware adapter `nvidia ampere`, 3,916 triangles,
  3 markers, orbit yaw changed and zoom changed, GPU framebuffer readback
  non-zero, no page errors. The screenshot and raw readback PNG are saved next
  to this notebook (`rendered-browser.png`, `rendered-webgpu.png`).
- Durable copies live in VFS under `vfs://fpl/artifacts/transmog-cfd-1212/`.
- The final cell prints a machine-readable provenance block for the run.
""")

code("""provenance = {
    "schema": "transmog.cfd.notebook.provenance.v1",
    "generated_at_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    "jupyter": {"root": str(ROOT), "kernel": "python3", "soil_kernel_working": False},
    "vfs": {
        "dir": f"vfs://fpl/{VFS_DIR}",
        "fine_obj": {"ref": f"vfs://fpl/{VFS_DIR}/bentpipe-fine.obj", "content_id": fine_cid, "sha256": sha256(fine_bytes)},
        "coarse_obj": {"ref": f"vfs://fpl/{VFS_DIR}/bentpipe-coarse.obj", "content_id": coarse_cid, "sha256": sha256(coarse_bytes)},
        "report": {"ref": f"vfs://fpl/{VFS_DIR}/mesh-report.json", "content_id": report_cid, "sha256": sha256(report_bytes)},
    },
    "mesh": {"vertices": len(fine_verts), "triangles": len(fine_tris), "watertight": report["fine"]["watertight"], "content_hash": report["fine"]["content_hash"]},
    "render": {"schema": scene["schema"], "backend_in_browser": "WebGPU (Chromium 1255, nvidia ampere) verified separately; see browser-evidence.json", "saved_png": str(ASSETS / "rendered-frame.png"), "webgpu_shader_fix": "mesh WGSL let->var in the copied mu_trajectory3d.js"},
    "goals": {"source": "black_book::thermal::surface_loss for heat only; placeholders otherwise", "solver_ran": False},
    "not_claimed": report["not_claimed"],
}
(ASSETS / "run-provenance.json").write_text(json.dumps(provenance, indent=2, sort_keys=True))
print(json.dumps(provenance, indent=2, sort_keys=True))
""")

nb = {
    "cells": cells,
    "metadata": {
        "kernelspec": {"display_name": "Python 3 (ipykernel)", "language": "python", "name": "python3"},
        "language_info": {"name": "python", "version": "3.14.4", "mimetype": "text/x-python", "file_extension": ".py"},
        "soil_journal": {
            "name": "TransmogCFD",
            "mode": "transmog-cfd-feature-surface",
            "renderer": "MuMesh3D (existing 3D engine, mesh mode)",
            "kernel_truth": "python3; soil kernelspec is registered but its SOIL_WASM path is missing",
            "actual": [
                "Transmog bentpipe surface mesh from transmog-fixtures",
                "transmog-core deterministic quality metrics",
                "black_book::thermal external-convection screen",
                "real Soil execution through wasmtime",
            ],
            "not_claimed": ["volume mesh", "OpenFOAM polyMesh", "CFD solve", "mesh-independence goal delta"],
        },
    },
    "nbformat": 4,
    "nbformat_minor": 5,
}
out = OUT / "TransmogCFD.ipynb"
out.write_text(json.dumps(nb, indent=1) + "\n")
print("wrote", out, len(out.read_text()), "bytes", len(cells), "cells")
