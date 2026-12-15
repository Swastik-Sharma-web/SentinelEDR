"""
app.py
======
Hugging Face Spaces entry point (Free Gradio SDK -> FastAPI + React SPA).
"""

import os
import uvicorn

os.environ.setdefault("SENTINELEDR_AUTO_STREAM", "1")
os.environ.setdefault("SENTINELEDR_DRY_RUN", "1")

# Satisfy Hugging Face ZeroGPU startup check if running on ZeroGPU hardware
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
