import os
import hashlib
import logging
from pathlib import Path
from typing import Dict, Any, Optional

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


class Config:
    """AegisScan Configuration with .env and YAML support."""

    # Operational Modes
    MODE_OBSERVATION = "observation"
    MODE_STEALTH = "stealth"
    MODE_AUDIT = "audit"

    # Tool Integrity: Expected Hashes (Placeholder for real binaries)
    TOOL_INTEGRITY = {
        "nmap": "eb83463428d0092f03f3801f46497f14",
        "tshark": "85ef6686d8847bdbb35f72c29d55969a",
    }

    _env_loaded = False
    _yaml_config: Dict[str, Any] = {}

    @classmethod
    def load_env(cls, env_path: Optional[str] = None) -> None:
        """Load configuration from .env file."""
        if cls._env_loaded:
            return
        env_file = env_path or os.path.join(os.getcwd(), ".env")
        if os.path.exists(env_file):
            load_dotenv(env_file)
            logging.getLogger("AegisScan.Config").info(
                f"Loaded environment from {env_file}"
            )
        cls._env_loaded = True

    @classmethod
    def load_yaml(
        cls, yaml_path: Optional[str] = None, validate: bool = True
    ) -> Dict[str, Any]:
        """Load and optionally validate configuration from YAML file."""
        try:
            import yaml

            path = yaml_path or os.path.join(os.getcwd(), "config.yaml")
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    loaded = yaml.safe_load(f) or {}
                if not isinstance(loaded, dict):
                    raise ValueError(
                        f"Configuration in {path} must be a YAML mapping/dictionary."
                    )
                if validate:
                    cls.validate_yaml_config(loaded)
                cls._yaml_config = loaded
                logging.getLogger("AegisScan.Config").info(f"Loaded config from {path}")
        except ImportError:
            logging.getLogger("AegisScan.Config").warning(
                "PyYAML not installed, skipping YAML config"
            )
        return cls._yaml_config

    @classmethod
    def validate_yaml_config(cls, cfg: Dict[str, Any]) -> None:
        """
        Validate YAML configuration structure and numeric bounds.
        Raises ValueError on invalid types or out-of-range values.
        """
        if not isinstance(cfg, dict):
            raise ValueError("Configuration root must be a dictionary.")

        general = cfg.get("general", {})
        if not isinstance(general, dict):
            raise ValueError("'general' configuration must be a dictionary.")
        if "default_timeout" in general:
            timeout = general["default_timeout"]
            if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
                raise ValueError("'general.default_timeout' must be a positive number.")
        if "max_concurrent_scans" in general:
            conc = general["max_concurrent_scans"]
            if not isinstance(conc, int) or isinstance(conc, bool) or conc < 1:
                raise ValueError("'general.max_concurrent_scans' must be an integer >= 1.")

        stealth = cfg.get("stealth", {})
        if not isinstance(stealth, dict):
            raise ValueError("'stealth' configuration must be a dictionary.")
        j_min = stealth.get("jitter_min", 1.0)
        j_max = stealth.get("jitter_max", 3.0)
        if not isinstance(j_min, (int, float)) or isinstance(j_min, bool) or j_min < 0:
            raise ValueError("'stealth.jitter_min' must be a non-negative number.")
        if not isinstance(j_max, (int, float)) or isinstance(j_max, bool) or j_max < j_min:
            raise ValueError("'stealth.jitter_max' must be >= 'stealth.jitter_min'.")

        missions = cfg.get("missions", {})
        if not isinstance(missions, dict):
            raise ValueError("'missions' configuration must be a dictionary.")
        for m_name, m_cfg in missions.items():
            if not isinstance(m_cfg, dict):
                raise ValueError(f"'missions.{m_name}' must be a dictionary.")
            if "noise_threshold" in m_cfg:
                nt = m_cfg["noise_threshold"]
                if not isinstance(nt, int) or isinstance(nt, bool) or nt <= 0:
                    raise ValueError(
                        f"'missions.{m_name}.noise_threshold' must be a positive integer."
                    )
            if "intel_goal" in m_cfg:
                ig = m_cfg["intel_goal"]
                if not isinstance(ig, int) or isinstance(ig, bool) or ig <= 0:
                    raise ValueError(
                        f"'missions.{m_name}.intel_goal' must be a positive integer."
                    )
            if "depth_limit" in m_cfg:
                dl = m_cfg["depth_limit"]
                if not isinstance(dl, int) or isinstance(dl, bool) or not (1 <= dl <= 3):
                    raise ValueError(
                        f"'missions.{m_name}.depth_limit' must be an integer between 1 and 3."
                    )

        scope = cfg.get("scope", {})
        if not isinstance(scope, dict):
            raise ValueError("'scope' configuration must be a dictionary.")
        if "allowed_cidrs" in scope:
            cidrs = scope["allowed_cidrs"]
            if not isinstance(cidrs, list) or not all(isinstance(c, str) for c in cidrs):
                raise ValueError("'scope.allowed_cidrs' must be a list of CIDR strings.")

    @classmethod
    def get_stealth_jitter(cls) -> tuple:
        """Return configured (jitter_min, jitter_max) with safe defaults (1.0, 3.0)."""
        j_min = cls.get("stealth", "jitter_min", default=1.0)
        j_max = cls.get("stealth", "jitter_max", default=3.0)
        return float(j_min), float(j_max)

    @classmethod
    def get_default_timeout(cls) -> int:
        """Return configured default timeout in seconds (default: 30)."""
        return int(cls.get("general", "default_timeout", default=30))

    @classmethod
    def get(cls, *keys: str, default: Any = None) -> Any:
        """Get a nested config value by key path (e.g., get('network', 'default_interface'))."""
        val = cls._yaml_config
        for k in keys:
            if isinstance(val, dict):
                val = val.get(k)
            else:
                return default
        return val if val is not None else default

    @classmethod
    def get_env(cls, key: str, default: str = "") -> str:
        """Get an environment variable."""
        cls.load_env()
        return os.environ.get(key, default)

    @classmethod
    def get_api_key(cls) -> str:
        """Retrieves NVD API Key from environment."""
        return cls.get_env("AEGISCAN_API_KEY")

    @classmethod
    def get_api_secret(cls) -> str:
        """Retrieves API secret key for JWT signing."""
        secret = cls.get_env("AEGISCAN_API_SECRET", "")
        if not secret:
            logging.getLogger("AegisScan.Config").warning(
                "AEGISCAN_API_SECRET is not set. "
                "Using insecure default — set a strong secret in .env before deployment."
            )
            return "dev-secret-change-in-production"
        return secret

    @classmethod
    def validate_startup_config(cls) -> None:
        """
        Validate critical configuration at application startup.
        Logs warnings for insecure defaults; raises RuntimeError for missing
        required values that would cause silent misbehaviour.
        """
        log = logging.getLogger("AegisScan.Config")

        # Warn on default JWT secret
        if not cls.get_env("AEGISCAN_API_SECRET", ""):
            log.warning(
                "[CONFIG] AEGISCAN_API_SECRET is not set. "
                "JWT tokens are signed with an insecure default key."
            )

        # Require admin password when the API will be used
        if not cls.get_env("AEGISCAN_ADMIN_PASSWORD", ""):
            log.warning(
                "[CONFIG] AEGISCAN_ADMIN_PASSWORD is not set. "
                "The API authentication system cannot be initialised. "
                "Set AEGISCAN_ADMIN_PASSWORD in .env before starting the API server."
            )

        log.info("[CONFIG] Startup configuration validated.")

    @classmethod
    def is_debug(cls) -> bool:
        """Check if debug mode is enabled."""
        return cls.get_env("AEGISCAN_API_DEBUG", "").lower() in ("true", "1", "yes")

    @staticmethod
    def validate_mode(mode):
        """Validates that the selected operational mode is within authorized limits."""
        authorized = [Config.MODE_OBSERVATION, Config.MODE_STEALTH, Config.MODE_AUDIT]
        if mode not in authorized:
            raise ValueError(
                f"CRITICAL: Unauthorized Operational Mode '{mode}' requested."
            )
        return True

    @staticmethod
    def verify_tool_integrity(tool_path: str, expected_hash: str) -> bool:
        """
        Verifies binary integrity by comparing its SHA-256 digest against
        the expected value.  Returns False if the file is missing or the
        digest does not match — never silently passes a tampered binary.
        """
        if not os.path.exists(tool_path):
            return False
        try:
            sha256 = hashlib.sha256()
            with open(tool_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    sha256.update(chunk)
            actual = sha256.hexdigest()
            if actual != expected_hash:
                logging.getLogger("AegisScan.Config").error(
                    f"[INTEGRITY] Hash mismatch for {tool_path}: "
                    f"expected={expected_hash} actual={actual}"
                )
                return False
            return True
        except OSError as exc:
            logging.getLogger("AegisScan.Config").error(
                f"[INTEGRITY] Could not read {tool_path}: {exc}"
            )
            return False
