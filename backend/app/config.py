import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    vultr_inference_base_url: str = os.getenv(
        "VULTR_INFERENCE_BASE_URL", "https://api.vultrinference.com/v1"
    )
    vultr_inference_key: str = os.getenv("VULTR_INFERENCE_KEY") or os.getenv(
        "VULTR_INFERENCE_API_KEY", ""
    )
    vultr_model: str = os.getenv("VULTR_MODEL", "glm-5.3-flash")
    vultr_fallback_model: str = os.getenv(
        "VULTR_FALLBACK_MODEL", "deepseek-v4.1-flash-1017"
    )
    sandbox_image: str = os.getenv("SANDBOX_IMAGE", "detonationbox-sandbox:latest")
    sandbox_timeout_seconds: int = int(os.getenv("SANDBOX_TIMEOUT_SECONDS", "15"))
    sandbox_memory_limit: str = os.getenv("SANDBOX_MEMORY_LIMIT", "256m")
    sandbox_cpus: str = os.getenv("SANDBOX_CPUS", "0.5")
    sandbox_pids_limit: int = int(os.getenv("SANDBOX_PIDS_LIMIT", "64"))
    max_agent_steps: int = int(os.getenv("MAX_AGENT_STEPS", "3"))
    vultr_region: str = os.getenv("VULTR_REGION", "sto (Stockholm)")


settings = Settings()

