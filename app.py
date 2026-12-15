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

try:
    import spaces  # type: ignore

    @spaces.GPU
    def _hf_gpu_ping() -> bool:
        return True
except Exception:
    pass

from api.server import app  # noqa: E402

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "7860"))
    uvicorn.run(app, host="0.0.0.0", port=port)
