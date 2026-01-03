import logging
import os
import gzip
from typing import Generator

# Initialize logger for this module
logger = logging.getLogger(__name__)

def analyze_log(file_path: str) -> Generator[str, None, None]:
    """
    Reads a log file line-by-line using a generator to save memory.
    Automatically handles GZIP compression and encoding errors.

    Args:
        file_path (str): Path to the log file (e.g., 'auth.log' or 'syslog.2.gz').

    Yields:
        str: A single cleaned line from the log file.
    """
    
    # 1. Input Validation
    if not os.path.exists(file_path):
        logger.error(f"Target file not found: {file_path}")
        return

    # 2. Smart File Opening
    # If the file ends in .gz, use the gzip library. Otherwise, standard open.
    if file_path.endswith('.gz'):
        open_func = gzip.open
    else:
        open_func = open

    try:
        # 3. Safe Reading
        # mode='rt': Read Text (required for gzip to behave like a normal text file)
        # encoding='utf-8': Standard for logs.
        # errors='replace': The Secret Sauce. If a log line has garbage binary data,
        # it replaces it with a '?' symbol instead of crashing the whole script.
        with open_func(file_path, mode='rt', encoding='utf-8', errors='replace') as file:
            for line in file:
                # Yield trimmed lines to remove newline characters immediately
                yield line.strip()

    except PermissionError:
        logger.error(f"Permission denied: You do not have access to read '{file_path}'. Try running with sudo.")
    except OSError as e:
        logger.error(f"OS Error while reading file: {e}")
    except Exception as e:
        logger.error(f"Unexpected error in analyzer: {e}")