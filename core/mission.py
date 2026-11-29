"""
Strategic Mission Layer for AegisScan Strategic v4.0.

Phase 1 changes
---------------
* Validates ``mission_type`` and ``noise_budget``.
* Reads mission thresholds (``noise_threshold``, ``intel_goal``,
  ``depth_limit``) from ``config.yaml`` (via ``Config``) with documented
  fallbacks.
* Aligns ``noise_budget`` with ``thresholds["noise_limit"]`` so
  ``should_disengage()`` enforces the configured mission threshold.
"""

import logging
from typing import Any, Dict, Optional

from core.config import Config


class MissionTypes:
    RECON = "RECON"  # Goal: Intelligence Gain. Profile: Stealthy.
    VALIDATION = "VALIDATION"  # Goal: Confirm Exposure. Profile: Accurate.
    EMULATION = "EMULATION"  # Goal: Defensive Training. Profile: Noisy/Realistic.
    ALL = (RECON, VALIDATION, EMULATION)


_DEFAULT_MISSION_THRESHOLDS: Dict[str, Dict[str, Any]] = {
    MissionTypes.RECON: {
        "noise_limit": 50,
        "intel_goal": 100,
        "depth_limit": 2,
        "disengage_on_detection": True,
    },
    MissionTypes.VALIDATION: {
        "noise_limit": 30,
        "intel_goal": 75,
        "depth_limit": 1,
        "disengage_on_detection": False,
    },
    MissionTypes.EMULATION: {
        "noise_limit": 75,
        "intel_goal": 150,
        "depth_limit": 3,
        "disengage_on_detection": False,
    },
}


class MissionEngine:
    """The strategic mission layer for intent-aware operations."""

    def __init__(
        self,
        mission_type: str = MissionTypes.RECON,
        noise_budget: Optional[int] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not isinstance(mission_type, str) or mission_type.upper() not in MissionTypes.ALL:
            raise ValueError(
                f"Invalid mission_type '{mission_type}'. Must be one of {MissionTypes.ALL}."
            )

        self.mission_type = mission_type.upper()
        self.logger = logging.getLogger("AegisScan.Mission")
        self._config = config if config is not None else Config._yaml_config
        self.thresholds = self._get_thresholds()

        if noise_budget is not None:
            if not isinstance(noise_budget, (int, float)) or isinstance(noise_budget, bool) or noise_budget <= 0:
                raise ValueError("noise_budget must be a positive number.")
            self.noise_budget = int(noise_budget)
        else:
            self.noise_budget = int(self.thresholds["noise_limit"])

        self.depth_limit: int = int(self.thresholds["depth_limit"])
        self.current_noise = 0
        self.risk_level = 0
        self.intel_value = 0

    def _get_thresholds(self) -> Dict[str, Any]:
        """Load mission thresholds from config with validated defaults."""
        defaults = dict(_DEFAULT_MISSION_THRESHOLDS[self.mission_type])
        missions_cfg = self._config.get("missions", {}) if isinstance(self._config, dict) else {}
        mission_cfg = missions_cfg.get(self.mission_type.lower(), {})

        if isinstance(mission_cfg, dict):
            if "noise_threshold" in mission_cfg:
                nt = mission_cfg["noise_threshold"]
                if not isinstance(nt, int) or isinstance(nt, bool) or nt <= 0:
                    raise ValueError(
                        f"Invalid noise_threshold '{nt}' for mission {self.mission_type}."
                    )
                defaults["noise_limit"] = nt
            if "intel_goal" in mission_cfg:
                ig = mission_cfg["intel_goal"]
                if not isinstance(ig, int) or isinstance(ig, bool) or ig <= 0:
                    raise ValueError(
                        f"Invalid intel_goal '{ig}' for mission {self.mission_type}."
                    )
                defaults["intel_goal"] = ig
            if "depth_limit" in mission_cfg:
                dl = mission_cfg["depth_limit"]
                if not isinstance(dl, int) or isinstance(dl, bool) or not (1 <= dl <= 3):
                    raise ValueError(
                        f"Invalid depth_limit '{dl}' for mission {self.mission_type}."
                    )
                defaults["depth_limit"] = dl

        return defaults

    def record_action(self, noise_cost: int = 5, intel_gain: int = 10) -> None:
        """Records an action and its strategic impact."""
        if noise_cost < 0 or intel_gain < 0:
            raise ValueError("noise_cost and intel_gain must be non-negative.")
        self.current_noise += noise_cost
        self.intel_value += intel_gain
        self.logger.info(
            "[MISSION] Budget Update: Noise %d/%d | Intel %d/%d",
            self.current_noise,
            self.noise_budget,
            self.intel_value,
            self.thresholds["intel_goal"],
        )

    def should_disengage(self) -> bool:
        """Strategic stop condition check."""
        if self.current_noise >= self.noise_budget:
            self.logger.critical(
                "[STRATEGIC] Noise budget EXCEEDED (%d/%d). Initiating tactical disengagement.",
                self.current_noise,
                self.noise_budget,
            )
            return True
        return False

    def evaluate_gain_vs_exposure(self) -> str:
        """Analyzes mission health (gain vs. noise exposure)."""
        if self.intel_value > 0 and self.current_noise > 0:
            ratio = self.intel_value / self.current_noise
            if ratio < 0.5 and self.thresholds.get("disengage_on_detection", False):
                self.logger.warning(
                    "[STRATEGIC] High Exposure/Low Gain detected (ratio=%.2f). Recommending restraint.",
                    ratio,
                )
                return "CAUTION"
        return "STABLE"
