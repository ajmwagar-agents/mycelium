# Transmog CFD notebook surface

Work item: `transmog-kucd` (Marbles project `transmog`, book `fpl/avery/marbles`).

This directory carries the source and evidence for the Transmog-native CFD feature
surface notebook. The executed notebook is also served live and stored durably in VFS.

## Ground truth (agora-one, 2026-12-12)

- **Live user-facing Jupyter**: JupyterLab **4.6.7** preview at
  `https://jupyter.fpl.dev` → vouch identity `avery@fpl.dev` →
  public-bridge nginx → `http://[fd7a:115c:a1f0:0:5aab:28ee:ebe3:a67f]:8888`.
  Root: `/home/ajmwagar/swiss-watch/jupyter-preview/root`.
- **Kernels**: `python3` works. The registered `soil` kernelspec is **broken**:
  `SOIL_WASM` points at `/home/ajmwagar/src/soil-rust-pilot/target/wasm32-wasip2/release/soil-wasm.wasm`,
  which does not exist; executing any cell returns `SoilReplError`. The separate
  managed `jupyter-fpl` instance (`100.80.85.86:8921`) has only `python3` and the
  same broken soil spec.
- **Notebook path in the live server**:
  `workbench/transmog-cfd-1212/TransmogCFD.ipynb`
  → `https://jupyter.fpl.dev/lab/tree/workbench/transmog-cfd-1212/TransmogCFD.ipynb`.
  A mirror is also at `journals/TransmogCFD.ipynb` on the managed fpl instance.
- **VFS**: the fpl desktop VFS (`vfs://fpl`) is read with
  `soil --root ~/.local/share/fungos/desktops/fpl ...` and written through a
  `soil shell --mount` FUSE session. Notebooks are not automatically VFS-backed;
  the notebook and its artifacts are explicitly copied to VFS for durability.
- **Transmog checkout**: `/home/ajmwagar/tm-build-oXxDH8` (source export, **no
  `.git`**). It has `transmog-core`, `-fixtures`, `-gpu`, `-dfm`, `-estimate`,
  `black_book`, and `web/`. It has **no `transmog-mesh` crate**, no OpenFOAM
  writer, and no Netgen link. `docs/prime-time-gap-assessment.md` records volume
  meshing and OpenFOAM `polyMesh` output as missing.
- **OpenFOAM**: not installed on this host.

## What the notebook does

1. Loads a real model from VFS: the Transmog `bentpipe` fixture, written as an OBJ
   with named `inlet` / `outlet` / `wall` groups. The notebook re-parses the VFS
   bytes and checks counts against the Rust report.
2. Reports deterministic surface-mesh quality from `transmog-core::MeshData` for a
   fine (48×40) and coarse (12×10) mesh. This is the closest real equivalent to a
   `transmog-mesh` quality report in the current source.
3. Renders the mesh with the existing Mu mesh engine (`soil.mesh3d.scene.v1`),
   WebGPU-first, with a categorical patch field and orbit controls.
4. Defines a Transmog-native goals schema (`transmog.cfd.goals.v1`) for pressure
   drop, flow rate, wall heat rejection and wall temperature, with convergence
   criteria. Only the wall heat rejection has a real value, from
   `black_book::thermal::surface_loss`; the rest are explicit placeholders.
5. Compares the two mesh densities geometrically. No goal delta is reported
   because no solver goals exist.
6. Runs a real Soil program through `wasmtime` + canonical `soil-wasm.wasm`
   (the Soil Jupyter kernel itself does not run here).

No SolidFlow code, assets, or text was used. SolidFlow is LGPL-2.1; nothing LGPL
is linked. OpenFOAM was not used.

## Real numbers

Fine mesh (`transmog_fixtures::build_mesh("bentpipe")`):

| metric | value |
|---|---|
| vertices / triangles | 1,960 / 3,916 |
| boundary faces (flow caps) | 76 |
| boundary edges / non-manifold / degenerate | 0 / 0 / 0 |
| invalid count | 0 |
| watertight | true |
| edge length min / mean / max (mm) | 0.5855 / 0.8632 / 8.0 |
| triangle area min / max (mm²) | 0.03082 / 2.503 |
| max aspect ratio | 25.41 (cap fan slivers) |
| surface area / enclosed volume | 1,044.14 mm² / 1,882.20 mm³ |
| content hash | `c0edf0db1bd285a0` |

Coarse mesh (12×10): 130 verts / 256 tris, watertight, edge mean 3.303 mm,
surface 1,023.22 mm², volume 1,766.95 mm³, content hash `acd1ddd464937b9f`.

`black_book::thermal::surface_loss` (wall only, 80 °C surface / 25 °C ambient,
ε = 0.9, h_conv = 8.93 W/m²K, h_rad = 7.10 W/m²K): **0.832304 W**. This is an
analytic screen, not a CFD result.

## Verification

- Headless `nbconvert` against the preview `python3` kernel: 16 cells, 7 executed
  code cells, **0 error outputs**, 1 saved PNG.
- Live Jupyter API `GET /api/contents/workbench/transmog-cfd-1212/TransmogCFD.ipynb?content=1`
  returned 200 with 16 cells and no error outputs. The managed instance API also
  returned 200 for `journals/TransmogCFD.ipynb`.
- Browser: Playwright Chromium 1255, headless, real NVIDIA Ampere adapter via
  Vulkan. Mode `webgpu`; 3,916 triangles; 3 markers; orbit yaw changed
  (-1.0 → 0.12), zoom changed (1.35 → 1.512); GPU framebuffer readback
  non-zero; no page errors. Screenshot and raw readback are in VFS.
- Headless `page.screenshot()` does **not** composite the WebGPU surface on this
  driver (the overlay/axes appear, the canvas is black). The raw GPU readback
  (`rendered-webgpu.png`) is the artifact that proves the mesh pixels.

## Bug found in the shared Mu mesh WebGPU path

The shared `workbench/transmog-1212/mu_trajectory3d.js` declares `let t` in the
mesh fragment shader and then reassigns it. That is invalid WGSL, so
`createShaderModule` fails, the mesh pipeline is invalid, and every mesh WebGPU
view renders nothing while the status line still says “WebGPU”. This also affects
the pre-existing EngineeringLab mesh view. This notebook uses a copied asset with
the one-line `let` → `var` fix (`mu_trajectory3d-mesh-wgsl.patch`); the shared
copy was not modified. The fix is required for any real WebGPU mesh verification.

## VFS manifest

Root: `vfs://fpl/artifacts/transmog-cfd-1212/`

| path | content id | sha256 |
|---|---|---|
| `TransmogCFD.ipynb` | `blake3:d481963dc17732142f8f486d8e41c05f14f9a4077f6553ced0089c279a75962e` | `9e47980aa7c3a47f4d8a5849104e2a35119d6a7dd776d88bbf2f70ebc3681de5` |
| `bentpipe-fine.obj` | `blake3:b375815d088a3f0c189b8b3fe96d90b1414e90a0ae2436099542ebb1babd97f0` | `cff1f7f3806060024528ab7b256eaefba5a0b96f2cb70431d45532ba762d5c2e` |
| `bentpipe-coarse.obj` | `blake3:b5090977f23891803a11a81209566cda31738770bb9caaff8591574d542a7c3e` | `069331ec5d6659107fbbe32c2cdd6db446e2cf5d50efc4324533d744269db348` |
| `mesh-report.json` | `blake3:50b19556f6e3c18e4c6026079d975d21cad75a719f936732ed2685c7dfc28bfb` | `d053980a9808718d3b00b54c7de6efc09258bc79daef8a12efeff11a4ac8d4b9` |
| `rendered-frame.png` (static) | `blake3:4d9ae7dec5ebc64569a4877371f4fe80d34af366607998cbb62db34690801c18` | `8951399e90c04cabd1ac68c440abbcf98d4f794644d6f1bcd0c39d6cd4c35b08` |
| `rendered-webgpu.png` (GPU readback) | `blake3:a18bac905e90fb54dd37412a3bb3f12ed223c85c1c4c9180baf37d30421c26f0` | `ad6d76924574b05f062972d1abd862942699ef976d4086988a66b2e53104d865` |
| `rendered-browser.png` (overlay screenshot) | `blake3:1a702796863d2b332e21c9a5d16cef4ef37ae623261289b2cf53f1b669c96064` | `b60aed17ae801b35b38d365132d48bdd125ed7facc84b323b2524e720ffb59ff` |
| `scene.json` | `blake3:70d3d745bc25aaa5ce1099aa195024de14c4e84f5aec55b92dece98fed9751b8` | `9c194630ad6f44db3198db7414e5e92b292109e3926b45a0a4a4ad75847a6bd7` |
| `flow-goals.json` | `blake3:59b3e973630bef038a5a4150addb8a8f5963661d8e7ff4324d7bfc3cfe888d61` | `1d2b828771018791a016849313d78d7c963a07faed402d1f08e61b35b005d573` |
| `browser-evidence.json` | `blake3:94503f81100c540c390bc76d9eaabd4059fb4bca994db0c14feea21fc941b4b1` | `053341aa02917c6230bd4c354bb00a6f7b476f5b8a3c1dc63598ea2e35a3fe21` |
| `run-provenance.json` | `blake3:c4df5d369d0755ee7fdaf1be0a694ec310fdfef15822854085015d2bc2fc8a51` | `a6d570dbfcfc12b3389b0efcd12e709f57839db0e7832491c321f475ab4b4e43` |

Also present: `assets/` (copied Mu renderer with the WGSL fix), `source/`
(helper crate + builder + browser check), `soil-input.json`, and
`soil-read-manifest.soil`.

## Reproduction

```sh
# build the model/report helper inside the Transmog export workspace
cp -r transmog-cfd-model /home/ajmwagar/tm-build-oXxDH8/crates/transmog-notebook-cfd
# add "crates/transmog-notebook-cfd" to that workspace members
cargo build --offline --release -p transmog-notebook-cfd
./target/release/transmog-cfd-model /tmp/tcfd-out

# execute the notebook in the live preview runtime
cd /home/ajmwagar/swiss-watch/jupyter-preview/root/workbench/transmog-cfd-1212
JUPYTER_PATH=/home/ajmwagar/swiss-watch/jupyter-preview/venv/share/jupyter \
  /home/ajmwagar/swiss-watch/jupyter-preview/venv/bin/python -m nbconvert \
  --to notebook --execute --inplace --ExecutePreprocessor.kernel_name=python3 TransmogCFD.ipynb

# browser WebGPU/orbit/readback check
/home/ajmwagar/swiss-watch/jupyter-preview/venv/bin/python browser_check.py
```

## Not claimed

- No volume/tetrahedral mesh, no OpenFOAM `polyMesh`/boundary file.
- No CFD solve: pressure drop, mass flow, drag/lift are placeholders.
- No mesh-independence goal delta (no real goal values).
- The shared Mu mesh shader bug remains unfixed outside this notebook's copied
  asset.
