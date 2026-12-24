"""Central configuration. All storage paths come from here (never hardcode elsewhere)."""
from __future__ import annotations
import os, shutil
from dataclasses import dataclass, field
from pathlib import Path


def _root() -> Path:
    env = os.environ.get("AEGIS_ROOT")
    return Path(env) if env else Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    root: Path = field(default_factory=_root)
    ollama_url: str = os.environ.get("AEGIS_OLLAMA_URL", "http://127.0.0.1:11434")
    llm_model: str = os.environ.get("AEGIS_LLM_MODEL", "qwen3:4b")
    embed_model: str = os.environ.get("AEGIS_EMBED_MODEL", "nomic-embed-text")
    max_iterations: int = int(os.environ.get("AEGIS_MAX_ITERATIONS", "2"))

    @property
    def db_dir(self) -> Path: return self.root / "database"
    @property
    def db_path(self) -> Path:
        return Path(os.environ.get("AEGIS_DB", self.db_dir / "aegis.db"))
    @property
    def qdrant_dir(self) -> Path: return self.db_dir / "qdrant"
    @property
    def datasets_dir(self) -> Path: return self.root / "datasets"
    @property
    def reports_dir(self) -> Path: return self.root / "reports"
    @property
    def evaluation_dir(self) -> Path: return self.root / "evaluation"
    @property
    def logs_dir(self) -> Path: return self.root / "logs"

    def ensure_dirs(self) -> None:
        for p in (self.db_dir, self.datasets_dir, self.reports_dir, self.evaluation_dir, self.logs_dir):
            p.mkdir(parents=True, exist_ok=True)


def get_settings() -> Settings:
    return Settings()


def storage_health() -> dict:
    """Report capacity of the drives AEGIS depends on and the effective cache env vars."""
    out: dict = {"drives": {}, "env": {}}
    for drv in ("C:\\", "E:\\"):
        try:
            u = shutil.disk_usage(drv)
            out["drives"][drv] = {"total_gb": round(u.total / 2**30, 1), "free_gb": round(u.free / 2**30, 1)}
        except OSError:
            out["drives"][drv] = None
    for k in ("OLLAMA_MODELS", "HF_HOME", "PIP_CACHE_DIR", "TORCH_HOME"):
        v = os.environ.get(k)
        out["env"][k] = {"value": v, "on_E": bool(v and v.upper().startswith("E:"))}
    c = out["drives"].get("C:\\")
    out["warnings"] = ["C: free space below 5 GB"] if c and c["free_gb"] < 5 else []
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(storage_health(), indent=2))
