import unittest
import sys
import os

# 1. Fix Imports
# This tells Python to look for detector.py and config.py in the folder above this one.
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector import detect_suspicious_activities
import config

class TestSentinelDetector(unittest.TestCase):

    def test_brute_force_detection(self):
        """
        Scenario: An attacker (192.168.1.50) tries to login 12 times and fails.
        Expected: The detector should return ONE alert of type 'brute_force'.
        """
        # Create 12 fake log lines
        fake_logs = [
            f"Jan 10 14:00:{i:02d} server sshd[123]: Failed password for root from 192.168.1.50 port 22 ssh2"
            for i in range(12)
        ]

        # Feed them to the detector
        alerts = detect_suspicious_activities(fake_logs)

        # Check results
        self.assertEqual(len(alerts), 1, "Should generate exactly 1 alert")
        self.assertEqual(alerts[0]['type'], 'brute_force', "Alert type should be brute_force")
        self.assertEqual(alerts[0]['ip'], '192.168.1.50', "IP should match the attacker")

    def test_sudo_unauthorized(self):
        """
        Scenario: User 'hacker' tries to run sudo but isn't allowed.
        Expected: The detector should return ONE alert of type 'unauthorized_command'.
        """
        fake_logs = [
            "Jan 10 14:32:00 server sudo: hacker : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/su"
        ]

        alerts = detect_suspicious_activities(fake_logs)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['type'], 'unauthorized_command')
        self.assertEqual(alerts[0]['user'], 'hacker')

    def test_clean_traffic(self):
        """
        Scenario: Normal traffic (successful logins or unrelated logs).
        Expected: Zero alerts.
        """
        fake_logs = [
            "Jan 10 14:00:00 server sshd[123]: Accepted password for admin from 192.168.1.50",
            "Jan 10 14:00:01 server kernel: [1234.56] USB device detected"
        ]

        alerts = detect_suspicious_activities(fake_logs)

        self.assertEqual(len(alerts), 0, "Clean traffic should not trigger alerts")

if __name__ == '__main__':
    unittest.main()