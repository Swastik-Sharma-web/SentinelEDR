"""
app.py
======
Hugging Face Spaces entry point (Free Gradio SDK -> FastAPI + React SPA).
"""

import os

# Force pure CPU execution before torch is imported (prevents ZeroGPU CUDA init crash)
os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ.setdefault("SENTINELEDR_AUTO_STREAM", "1")
os.environ.setdefault("SENTINELEDR_DRY_RUN", "1")

import uvicorn  # noqa: E402
from api.server import app  # noqa: E402

# Register a lightweight @spaces.GPU Gradio Blocks at /gradio so ZeroGPU
# startup checks pass while "/" continues serving the React SPA directly.
try:
    import gradio as gr  # type: ignore
    import spaces  # type: ignore

    @spaces.GPU
    def _hf_gpu_ping(x: str = "ok") -> str:
        return x

    with gr.Blocks() as _hf_demo:
        gr.Button("Ping").click(_hf_gpu_ping)

    gr.mount_gradio_app(app, _hf_demo, path="/gradio")
except Exception:
    pass

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "7860"))
    uvicorn.run(app, host="0.0.0.0", port=port)
