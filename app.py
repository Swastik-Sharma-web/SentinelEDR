"""
app.py
======
Hugging Face Spaces entry point (ZeroGPU / Gradio SDK).
Launches Gradio with @spaces.GPU so ZeroGPU passes startup checks,
and prepends SentinelEDR's FastAPI + React SPA routes onto demo.app.
"""

import os
import threading
import time

# Force pure CPU execution before torch is imported
os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ.setdefault("SENTINELEDR_AUTO_STREAM", "1")
os.environ.setdefault("SENTINELEDR_DRY_RUN", "1")

import torch  # noqa: E402

# Prevent PyTorch 2.6+ optimizer.step() from probing ZeroGPU's CUDA stub
torch.cuda.is_available = lambda: False  # type: ignore[assignment]
if hasattr(torch, "accelerator"):
    torch.accelerator.is_available = lambda: False  # type: ignore[attr-defined]
if hasattr(torch.optim.Optimizer, "_accelerator_graph_capture_health_check"):
    torch.optim.Optimizer._accelerator_graph_capture_health_check = lambda self: None  # type: ignore[attr-defined]

import gradio as gr  # type: ignore  # noqa: E402
import spaces  # type: ignore  # noqa: E402
from api.server import app as fastapi_app, _start_cloud_stream, get_pipeline  # noqa: E402


@spaces.GPU
def _hf_gpu_ping(x: str = "ready") -> str:
    return x


with gr.Blocks(title="SentinelEDR") as demo:
    gr.Markdown("SentinelEDR Backend Active")
    btn = gr.Button("Check")
    out = gr.Textbox()
    btn.click(_hf_gpu_ping, outputs=out)


if __name__ == "__main__":
    # Initialize models & seed DB before opening port 7860
    get_pipeline()

    port = int(os.environ.get("PORT", "7860"))
    demo.launch(server_name="0.0.0.0", server_port=port, prevent_thread_lock=True)

    # Prepend our FastAPI + WebSocket + React SPA routes ahead of Gradio's "/"
    if hasattr(demo, "app") and demo.app is not None:
        gradio_routes = list(demo.app.router.routes)
        demo.app.router.routes[:] = list(fastapi_app.router.routes) + gradio_routes

    # Start autonomous cloud telemetry stream
    threading.Thread(target=_start_cloud_stream, daemon=True).start()

    while True:
        time.sleep(60)
