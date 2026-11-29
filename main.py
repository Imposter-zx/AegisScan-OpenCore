"""
AegisScan Strategic v4.0 — CLI entry point.

Phase 0 changes
---------------
* Python 3.9+ is required and enforced at startup.
* --i-have-authorization flag is required for targets outside configured scope.
* ScopeGuard is applied before the engine runs.
* Config is loaded from config.yaml at startup.
* setup_logging respects AEGISCAN_LOG_LEVEL / config.yaml general.log_level.
"""

import sys

# ---------------------------------------------------------------------------
# Python version guard — must be first executable statement.
# ---------------------------------------------------------------------------
if sys.version_info < (3, 9):
    print(
        f"ERROR: AegisScan requires Python 3.9 or later.  "
        f"You are running {sys.version}.  "
        f"Please upgrade Python before continuing.",
        file=sys.stderr,
    )
    sys.exit(1)

import argparse
import logging
import time

from core.config import Config
from core.engine import ScanningEngine
from core.mission import MissionTypes
from core.scope import ScopeGuard, ScopeViolation


def setup_logging() -> None:
    """Configure root logging.  Level is read from config or env."""
    Config.load_yaml()
    log_level_str = Config.get("general", "log_level") or Config.get_env(
        "AEGISCAN_LOG_LEVEL", "INFO"
    )
    level = getattr(logging, log_level_str.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        handlers=[
            logging.FileHandler("aegisscan.log"),
            logging.StreamHandler(sys.stdout),
        ],
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AegisScan Strategic v4.0 — Mission-Aware Adversarial Simulation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py 127.0.0.1 --mode audit --mission RECON\n"
            "  python main.py 192.168.1.10 --i-have-authorization --mode audit\n"
        ),
    )
    parser.add_argument("target", help="Target host, IP address, or URL.")
    parser.add_argument(
        "-m",
        "--mode",
        default=Config.MODE_AUDIT,
        choices=[Config.MODE_AUDIT, Config.MODE_STEALTH, Config.MODE_OBSERVATION],
        help="Operational mode (default: audit).",
    )
    parser.add_argument(
        "--mission",
        default=MissionTypes.RECON,
        choices=[MissionTypes.RECON, MissionTypes.VALIDATION, MissionTypes.EMULATION],
        help="Strategic mission objective (default: RECON).",
    )
    parser.add_argument(
        "-d", "--depth", type=int, default=1, choices=[1, 2, 3],
        help="Scan depth (1–3, default: 1).",
    )
    parser.add_argument(
        "-i", "--interval", type=int, default=0,
        help="Interval in minutes for continuous mode (0 = single run).",
    )
    parser.add_argument(
        "-o", "--output", default="text",
        choices=["text", "json", "both", "stix", "cef"],
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--stealth", action="store_true",
        help="Enable stealth timing (overrides mode if set).",
    )
    parser.add_argument(
        "--i-have-authorization",
        dest="i_have_authorization",
        action="store_true",
        help=(
            "Confirm that you hold written, signed authorization to scan the target. "
            "Required for targets outside private/loopback networks."
        ),
    )

    args = parser.parse_args()
    setup_logging()
    logger = logging.getLogger("AegisScan")

    # Validate operational mode.
    Config.validate_mode(args.mode)

    # --- Scope enforcement ------------------------------------------------
    # Build ScopeGuard from loaded config and authorize the target before
    # any network activity occurs.
    scope_guard = ScopeGuard.from_config(Config._yaml_config)
    try:
        scope_guard.authorize(args.target, operator_consented=args.i_have_authorization)
    except ScopeViolation as exc:
        logger.error("[SCOPE] Authorization denied: %s", exc)
        print(
            f"\n[SCOPE VIOLATION] {exc}\n\n"
            "If you have written authorization, add the target's CIDR to\n"
            "scope.allowed_cidrs in config.yaml and re-run with\n"
            "--i-have-authorization.\n",
            file=sys.stderr,
        )
        sys.exit(2)

    print("------------------------------------------------------------")
    print(
        f"AEGISSCAN STRATEGIC v4.0 — MODE: {args.mode.upper()} | MISSION: {args.mission}"
    )
    print("------------------------------------------------------------")

    engine = ScanningEngine(
        args.target,
        args.depth,
        args.output,
        mode=args.mode,
        mission_type=args.mission,
        stealth=args.stealth,
        scope_guard=scope_guard,
        operator_consented=args.i_have_authorization,
    )

    try:
        if args.interval > 0:
            logger.info("Continuous mode enabled.  Interval: %d minutes.", args.interval)
            while True:
                engine.run()
                logger.info(
                    "Scan complete.  Waiting %d minutes for next cycle...", args.interval
                )
                time.sleep(args.interval * 60)
        else:
            engine.run()
            logger.info("Scan completed successfully.")

    except KeyboardInterrupt:
        logger.warning("Scan interrupted by user.  Exiting.")
        sys.exit(0)
    except Exception as exc:
        logger.error("Critical error during scan: %s", exc, exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
