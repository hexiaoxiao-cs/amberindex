"""AmberIndex: Cold archive, dual-track LTO-9 automation, and multimodal search foundation."""

from amberindex.config import AmberindexConfig, load_config
from amberindex.policy import PrivacyDecision, PrivacyPolicy, PrivacyTier, load_policy

__all__ = [
    "AmberindexConfig",
    "PrivacyDecision",
    "PrivacyPolicy",
    "PrivacyTier",
    "load_config",
    "load_policy",
]

__version__ = "0.1.0"
