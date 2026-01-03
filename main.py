import argparse
import os
import sys
import logging
import analyzer
import detector
import reporter

def main():
    # 0. Global Logging Configuration
    # We configure the root logger here. This gives the main application control 
    # over verbosity, rather than letting imported modules decide.
    logging.basicConfig(
        level=logging.ERROR, 
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    # 1. Setup Argument Parser
    parser = argparse.ArgumentParser(description="SentinelLog - Log Analysis Tool")
    parser.add_argument(
        '--log', 
        type=str, 
        required=True, 
        help="Path to the log file to analyze (e.g., logs/system.log)"
    )
    parser.add_argument(
        '--report', 
        type=str, 
        default='reports/security_report.txt', 
        help="Path to save the output report (default: reports/security_report.txt)"
    )
    args = parser.parse_args()

    # 2. Load Banner (Robust Pathing)
    # Fix: We now calculate the absolute path relative to this script file.
    # This prevents errors if you run the script from a different directory.
    base_dir = os.path.dirname(os.path.abspath(__file__))
    banner_path = os.path.join(base_dir, 'assets', 'banner.txt')

    if os.path.exists(banner_path):
        try:
            with open(banner_path, 'r', encoding='utf-8') as f:
                print(f.read())
        except Exception:
            # Fallback if file is unreadable
            print("SentinelLog - Advanced Log Monitoring & Alert System")
    else:
        print("SentinelLog - Advanced Log Monitoring & Alert System")

    # 3. Input Validation
    if not os.path.exists(args.log):
        print(f" [!] Error: Target log file '{args.log}' not found.")
        sys.exit(1)

    print(f" [*] Target: {args.log}")
    print(" [*] Status: Analyzing log data...")

    try:
        # 4. Core Logic
        # Fetch the generator (efficient memory usage)
        log_lines = analyzer.analyze_log(args.log)

        # Detect patterns
        # detector.py will use the logging config we set up above
        alerts = detector.detect_suspicious_activities(log_lines)

        # 5. Output & Reporting
        if not alerts:
            print(" [OK] No suspicious activities detected.")
            return

        print(f" [!] Detection complete. Found {len(alerts)} alerts.")
        print(" ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        
        # Display to console
        for alert in alerts:
            reporter.generate_alert(alert)

        # Ensure report directory exists before writing
        report_dir = os.path.dirname(args.report)
        if report_dir and not os.path.exists(report_dir):
            try:
                os.makedirs(report_dir)
            except OSError as e:
                print(f" [!] Error: Could not create report directory: {e}")
                sys.exit(1)

        # Save to file
        reporter.save_report(alerts, args.report)
        print(f" [+] Report successfully saved to: {args.report}")

    except KeyboardInterrupt:
        print("\n [!] Operation cancelled by user.")
        sys.exit(0)
    except Exception as e:
        # Catch unexpected crashes and show a clean error
        # We also log it so we have a timestamped record of the crash
        logging.critical(f"Critical failure in main loop: {e}")
        print(f"\n [!] Critical Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()