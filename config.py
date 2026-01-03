import re
from typing import Dict, Pattern, Any

# ==============================================================================
#  REGEX PATTERNS
# ==============================================================================
# We use re.VERBOSE to make patterns readable.
# 
# FIXES APPLIED:
# 1. Added trailing "\" after "for" in failed_login to handle the space correctly.
# 2. Changed "Invalid" to "[Ii]nvalid" to match lowercase logs from your system.log.
# ==============================================================================

PATTERNS: Dict[str, Pattern] = {
    'failed_login': re.compile(r"""
        Failed\ password\ for\     # Anchor: Match "Failed password for " (Note the trailing slash for space)
        (?:[Ii]nvalid\ user\ )?    # Optional: "invalid user " (Case insensitive I/i)
        ([\w\-@.]+)                # Group 1: Username (Alphanumeric, -, @, .)
        \ from\                    # Separator
        (\d{1,3}(?:\.\d{1,3}){3})  # Group 2: IPv4 Address
    """, re.VERBOSE),

    'invalid_user': re.compile(r"""
        [Ii]nvalid\ user\          # Anchor: Match "Invalid user " or "invalid user "
        ([\w\-@.]+)                # Group 1: Username
        \ from\                    # Separator
        (\d{1,3}(?:\.\d{1,3}){3})  # Group 2: IPv4 Address
    """, re.VERBOSE),

    'sudo_unauthorized': re.compile(r"""
        sudo:\                     # Anchor: Sudo prefix
        ([\w\-@.]+)\               # Group 1: Username
        :\ user\ NOT\ in\ sudoers  # Anchor: The specific violation message
    """, re.VERBOSE),
}

# ==============================================================================
#  DETECTION THRESHOLDS
# ==============================================================================
# These values tune the sensitivity of the detector.
# ==============================================================================

THRESHOLDS: Dict[str, int] = {
    'failed_attempts': 5,         # Alert after 5 failures (Noise filter)
    'brute_force_users': 3,       # Alert if 1 IP tries 3+ different users (Spraying)
    'brute_force_attempts': 10,   # Alert if 1 IP fails 10+ times (Brute force)
}

# ==============================================================================
#  SEVERITY LEVELS
# ==============================================================================
# Standardizing severity strings helps downstream tools (SIEM/Dashboards).
# ==============================================================================

SEVERITIES: Dict[str, str] = {
    'multiple_failed': 'MEDIUM',
    'brute_force': 'HIGH',
    'invalid_user': 'LOW',        # Often just noise/bots
    'unauthorized_command': 'HIGH', # Escalate this: Insider threat or compromised account
}

# ==============================================================================
#  DISPLAY LABELS
# ==============================================================================
# User-friendly names for reports and console output.
# ==============================================================================

ALERT_LABELS: Dict[str, str] = {
    'multiple_failed': 'Multiple Failed Login Attempts',
    'brute_force': 'Brute Force Attack Detected',
    'invalid_user': 'Invalid User Access Attempt',
    'unauthorized_command': 'Unauthorized Command Execution',
}