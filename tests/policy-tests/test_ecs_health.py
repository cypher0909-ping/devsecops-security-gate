import unittest
from unittest.mock import Mock

from scripts.wait_for_ecs_health import has_healthy_container, wait_for_healthy


class ECSHealthTests(unittest.TestCase):
    def test_has_healthy_container_requires_matching_running_container(self):
        task = {
            "health": "HEALTHY",
            "containers": [
                {
                    "name": "devsecops-app",
                    "health": "HEALTHY",
                    "status": "RUNNING",
                }
            ],
        }
        self.assertTrue(has_healthy_container([task], "devsecops-app"))
        self.assertFalse(has_healthy_container([task], "sidecar"))

    def test_has_healthy_container_rejects_unhealthy_task(self):
        task = {
            "health": "UNHEALTHY",
            "containers": [
                {
                    "name": "devsecops-app",
                    "health": "HEALTHY",
                    "status": "RUNNING",
                }
            ],
        }
        self.assertFalse(has_healthy_container([task], "devsecops-app"))

    def test_wait_for_healthy_retries_until_healthy(self):
        responses = [
            [],
            [{
                "health": "HEALTHY",
                "containers": [{
                    "name": "devsecops-app",
                    "health": "HEALTHY",
                    "status": "RUNNING",
                }],
            }],
        ]
        sleep = Mock()
        result = wait_for_healthy(
            lambda: responses.pop(0),
            "devsecops-app",
            attempts=3,
            interval_seconds=15,
            sleep=sleep,
        )

        self.assertTrue(result)
        sleep.assert_called_once_with(15)

    def test_wait_for_healthy_returns_false_after_timeout(self):
        sleep = Mock()
        self.assertFalse(wait_for_healthy(
            lambda: [],
            "devsecops-app",
            attempts=2,
            interval_seconds=15,
            sleep=sleep,
        ))
        sleep.assert_called_once_with(15)

    def test_wait_for_healthy_rejects_invalid_attempt_count(self):
        with self.assertRaisesRegex(ValueError, "attempts must be at least one"):
            wait_for_healthy(lambda: [], "devsecops-app", attempts=0)


if __name__ == "__main__":
    unittest.main()
