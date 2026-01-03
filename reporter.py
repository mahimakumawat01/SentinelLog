import json
import datetime
import logging
import os
from typing import List, Dict, Any
import config

# Initialize logger
logger = logging.getLogger(__name__)

def generate_alert(alert: Dict[str, Any]) -> None:
    """
    Prints a formatted alert to the console for the human operator.
    Handles missing keys gracefully to prevent crashes.
    """
    try:
        severity = alert.get('severity', 'UNKNOWN')
        alert_type_key = alert.get('type', 'unknown')
        alert_label = config.ALERT_LABELS.get(alert_type_key, alert_type_key.replace('_', ' ').title())
        
        # Color coding could be added here with ANSI codes if desired, 
        # but we'll stick to clean text for compatibility.
        print(" ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(f" [ {severity} ] 🚨 {alert_label}")
        
        if 'ip' in alert:
            print(f" IP Address : {alert['ip']}")
        if 'user' in alert:
            print(f" User       : {alert['user']}")
        if 'attempts' in alert:
            print(f" Attempts   : {alert['attempts']}")
        if 'users' in alert:
            print(f" Users Tried: {alert['users']}")
            
        timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        print(f" Timestamp  : {timestamp}")
        print(" ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print()
        
    except Exception as e:
        logger.error(f"Error displaying console alert: {e}")

def save_report(alerts: List[Dict[str, Any]], file_path: str) -> None:
    """
    Saves the alerts to a file. 
    Automatically detects JSON format based on file extension.
    
    Args:
        alerts: List of alert dictionaries.
        file_path: Destination path (e.g., 'reports/alert.json' or 'report.txt').
    """
    # Create directory if it doesn't exist (Defensive Coding)
    directory = os.path.dirname(file_path)
    if directory and not os.path.exists(directory):
        try:
            os.makedirs(directory)
        except OSError as e:
            logger.error(f"Failed to create directory {directory}: {e}")
            return

    try:
        # Smart Format Detection
        if file_path.lower().endswith('.json'):
            _save_json_report(alerts, file_path)
        else:
            _save_text_report(alerts, file_path)
            
    except PermissionError:
        logger.error(f"Permission denied: Cannot write to '{file_path}'. Check file permissions.")
    except IOError as e:
        logger.error(f"Disk I/O Error while saving report: {e}")
    except Exception as e:
        logger.error(f"Unexpected error saving report: {e}")

def _save_json_report(alerts: List[Dict[str, Any]], file_path: str) -> None:
    """Internal helper to write standard JSON output."""
    data = {
        "scan_date": datetime.datetime.now().isoformat(),
        "total_alerts": len(alerts),
        "alerts": alerts
    }
    
    with open(file_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=4)
        
    logger.info(f"Report saved in JSON format to {file_path}")

def _save_text_report(alerts: List[Dict[str, Any]], file_path: str) -> None:
    """Internal helper to write legacy text output."""
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write("========== SentinelLog Security Report ==========\n")
        f.write(f"Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Total Alerts: {len(alerts)}\n\n")
        
        for alert in alerts:
            severity = alert.get('severity', 'UNKNOWN')
            alert_type_key = alert.get('type', 'unknown')
            alert_label = config.ALERT_LABELS.get(alert_type_key, alert_type_key)
            
            f.write(f"[{severity}] {alert_label}\n")
            
            if 'ip' in alert:
                f.write(f"IP: {alert['ip']}\n")
            if 'user' in alert:
                f.write(f"User: {alert['user']}\n")
            if 'attempts' in alert:
                f.write(f"Attempts: {alert['attempts']}\n")
            if 'users' in alert:
                f.write(f"Users Tried: {alert['users']}\n")
            f.write("\n")
            
        f.write("===============================================\n")
        
    logger.info(f"Report saved in Text format to {file_path}")