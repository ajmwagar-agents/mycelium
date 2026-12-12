#!/usr/bin/env python3
"""Real Chromium/WebGPU check for the Transmog CFD mesh scene."""
import base64, functools, http.server, json, pathlib, struct, threading, zlib
from playwright.sync_api import sync_playwright


def write_png(path, rgba, width, height):
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xffffffff)
    rows = b"".join(b"\x00" + rgba[y*width*4:(y+1)*width*4] for y in range(height))
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(rows, 9))
           + chunk(b"IEND", b""))
    path.write_bytes(png)

ROOT = pathlib.Path("/home/ajmwagar/swiss-watch/jupyter-preview/root/workbench/transmog-cfd-1212")
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(ROOT)))
threading.Thread(target=server.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{server.server_port}/browser-test.html"
print("url", url)

with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=True, args=[
        "--enable-unsafe-webgpu", "--enable-features=Vulkan", "--use-angle=vulkan",
        "--disable-vulkan-surface", "--ignore-gpu-blocklist"])
    context = browser.new_context(viewport={"width": 1200, "height": 760}, device_scale_factor=2)
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(url, wait_until="load")
    page.wait_for_function("window.__ready === true", timeout=60000)
    evidence = page.evaluate("window.__evidence")
    print("mode:", evidence["mode"], "backend:", evidence["backend"])
    print("adapter:", json.dumps(evidence.get("adapter")))
    print("scene:", json.dumps(evidence["scene"]))
    assert evidence["schema"] == "soil.trajectory3d.gpu_evidence.v1"
    assert evidence["scene"]["kind"] == "mesh"
    assert evidence["scene"]["points"] == 3916
    assert evidence["scene"]["markers"] == 3
    before = page.evaluate("({yaw:window.api.scene.camera.yaw,zoom:window.api.scene.camera.zoom})")
    box = page.locator("canvas.mt-gpu" if evidence["mode"] == "webgpu" else "canvas.mt-gl").bounding_box()
    cx, cy = box["x"] + box["width"] * 0.55, box["y"] + box["height"] * 0.5
    page.mouse.move(cx, cy); page.mouse.down(); page.mouse.move(cx + 140, cy + 30, steps=8); page.mouse.up()
    after_yaw = page.evaluate("window.api.scene.camera.yaw")
    page.mouse.wheel(0, -300); page.wait_for_timeout(120)
    after_zoom = page.evaluate("window.api.scene.camera.zoom")
    assert abs(after_yaw - before["yaw"]) > 0.1, (before, after_yaw)
    assert after_zoom > before["zoom"], (before, after_zoom)
    page.wait_for_timeout(400)
    png = page.screenshot()
    (ROOT / "rendered-browser.png").write_bytes(png)
    # Headless screenshots do not composite the WebGPU surface on this driver.
    # Read the actual GPU framebuffer back and encode it losslessly.
    b64 = page.evaluate("api.readPixelsBase64()")
    raw = base64.b64decode(b64)
    hd = evidence["highDpi"]
    fw, fh = hd["framebufferWidth"], hd["framebufferHeight"]
    assert len(raw) == fw * fh * 4, (len(raw), fw, fh)
    write_png(ROOT / "rendered-webgpu.png", raw, fw, fh)
    sample = raw[::4096]
    nonwhite = sum(1 for i in range(0, len(raw), 4) if raw[i] < 240 or raw[i+1] < 240 or raw[i+2] < 240)
    print("readback mean:", sum(sample) / len(sample), "min:", min(sample), "max:", max(sample), "nonwhite px:", nonwhite)
    assert nonwhite > 1000, "WebGPU readback looks blank"
    evidence["orbit"] = {"yaw_before": before["yaw"], "yaw_after": after_yaw,
                         "zoom_before": before["zoom"], "zoom_after": after_zoom}
    evidence["page_errors"] = errors
    evidence["screenshot"] = str(ROOT / "rendered-browser.png")
    evidence["webgpu_readback"] = str(ROOT / "rendered-webgpu.png")
    (ROOT / "browser-evidence.json").write_text(json.dumps(evidence, indent=2, sort_keys=True))
    assert not errors, errors
    browser.close()
server.shutdown()
print("wrote", ROOT / "rendered-browser.png")
print("orbit/zoom: OK; page errors:", errors)
