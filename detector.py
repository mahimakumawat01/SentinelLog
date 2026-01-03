import logging
from collections import defaultdict
from typing import List, Dict, Any, Generator, Set
import config

# Initialize a logger specifically for this module.
# We do NOT use logging.basicConfig() here. That belongs in main.py.
logger = logging.getLogger(__name__)

# Safety constants to prevent Memory Exhaustion (OOM)
MAX_TRACKED_IPS = 10000 
MAX_TRACKED_USERS = 1000  # Separate limit for local user tracking

def detect_suspicious_activities(log_lines: Generator[str, None, None]) -> List[Dict[str, Any]]:
    """
    Analyzes log stream for suspicious patterns and generates alerts based on thresholds.
    
    Args:
        log_lines: A generator yielding lines from the log file.

    Returns:
        A list of dictionaries representing generated alerts.
    """
    
    # Data structures for aggregation
    failed_attempts: Dict[str, int] = defaultdict(int)
    users_per_ip: Dict[str, Set[str]] = defaultdict(set)
    invalid_users: Dict[str, int] = defaultdict(int)
    unauthorized: Dict[str, int] = defaultdict(int)

    # Flags to prevent log spam when limits are hit
    ip_limit_warned = False
    user_limit_warned = False

    for line in log_lines:
        if not line.strip():
            continue

        try:
            # 1. Detect Failed Logins
            match = config.PATTERNS['failed_login'].search(line)
            if match:
                user, ip = match.groups()
                # MEMORY PROTECTION: Only add if IP is already tracked OR we have space
                if ip in failed_attempts or len(failed_attempts) < MAX_TRACKED_IPS:
                    failed_attempts[ip] += 1
                    users_per_ip[ip].add(user)
                elif not ip_limit_warned:
                    logger.warning(f"Traffic limit ({MAX_TRACKED_IPS} IPs) reached. Stopping new IP tracking for failed logins.")
                    ip_limit_warned = True

            # 2. Detect Invalid User Access
            match = config.PATTERNS['invalid_user'].search(line)
            if match:
                user, ip = match.groups()
                # MEMORY PROTECTION: Check limit specifically for this dictionary
                if ip in invalid_users or len(invalid_users) < MAX_TRACKED_IPS:
                    invalid_users[ip] += 1
                elif not ip_limit_warned:
                    logger.warning(f"Traffic limit ({MAX_TRACKED_IPS} IPs) reached. Stopping new IP tracking for invalid users.")
                    ip_limit_warned = True

            # 3. Detect Unauthorized Sudo
            match = config.PATTERNS['sudo_unauthorized'].search(line)
            if match:
                user = match.group(1)
                # MEMORY PROTECTION: Check user limit
                if user in unauthorized or len(unauthorized) < MAX_TRACKED_USERS:
                    unauthorized[user] += 1
                elif not user_limit_warned:
                    logger.warning(f"User limit ({MAX_TRACKED_USERS}) reached. Stopping new user tracking for sudo violations.")
                    user_limit_warned = True

        except Exception as e:
            # Log the error but continue processing the next line
            logger.error(f"Error parsing line: {line[:50]}... -> {e}")
            continue

    # --- Analysis Phase Complete. Generate Alerts. ---
    
    alerts = []

    # 1. Analyze Brute Force & Repeated Failures
    for ip, count in failed_attempts.items():
        try:
            # Check Brute Force Thresholds
            if (count >= config.THRESHOLDS['brute_force_attempts'] or 
                len(users_per_ip[ip]) >= config.THRESHOLDS['brute_force_users']):
                
                alerts.append({
                    'type': 'brute_force',
                    'severity': config.SEVERITIES['brute_force'],
                    'ip': ip,
                    'attempts': count,
                    'users': len(users_per_ip[ip])
                })
            
            # Check Multiple Failures (Lower threshold)
            elif count >= config.THRESHOLDS['failed_attempts']:
                alerts.append({
                    'type': 'multiple_failed',
                    'severity': config.SEVERITIES['multiple_failed'],
                    'ip': ip,
                    'attempts': count
                })
        except KeyError as e:
            logger.error(f"Missing config key during alert generation: {e}")

    # 2. Analyze Invalid User Attempts
    for ip, count in invalid_users.items():
        if count > 0:
            alerts.append({
                'type': 'invalid_user',
                'severity': config.SEVERITIES['invalid_user'],
                'ip': ip,
                'attempts': count
            })

    # 3. Analyze Unauthorized Sudo
    for user, count in unauthorized.items():
        if count > 0:
            alerts.append({
                'type': 'unauthorized_command',
                'severity': config.SEVERITIES['unauthorized_command'],
                'user': user,
                'attempts': count
            })

    return alerts