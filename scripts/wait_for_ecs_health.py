#!/usr/bin/env python3
"""Poll ECS tasks until the configured application container is healthy."""

import argparse
import json
import subprocess
import sys
import time

ATTEMPTS = 20
INTERVAL_SECONDS = 15
QUERY = "tasks[].{health:healthStatus,containers:containers[].{name:name,health:healthStatus,status:lastStatus}}"


def has_healthy_container(tasks, container_name):
    if not isinstance(tasks, list):
        raise ValueError("ECS task health response must be a list")
    if not tasks:
        return False

    for task in tasks:
        if not isinstance(task, dict):
            raise ValueError("ECS task health entries must be objects")
        if task.get("health") != "HEALTHY":
            return False
        containers = task.get("containers", [])
        if not isinstance(containers, list):
            raise ValueError("ECS task containers must be a list")
        if not any(
            isinstance(container, dict)
            and container.get("name") == container_name
            and container.get("health") == "HEALTHY"
            and container.get("status") == "RUNNING"
            for container in containers
        ):
            return False
    return True


def wait_for_healthy(fetch_tasks, container_name, attempts=ATTEMPTS,
                     interval_seconds=INTERVAL_SECONDS, sleep=time.sleep):
    if attempts < 1:
        raise ValueError("attempts must be at least one")
    for attempt in range(attempts):
        if has_healthy_container(fetch_tasks(), container_name):
            return True
        if attempt + 1 < attempts:
            sleep(interval_seconds)
    return False


def fetch_task_health(cluster, task_arns):
    result = subprocess.run(
        [
            "aws", "ecs", "describe-tasks",
            "--cluster", cluster,
            "--tasks", *task_arns,
            "--query", QUERY,
            "--output", "json",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"AWS CLI returned invalid task health JSON: {exc}") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cluster")
    parser.add_argument("container")
    parser.add_argument("task_arns", nargs="+")
    args = parser.parse_args()
    try:
        healthy = wait_for_healthy(
            lambda: fetch_task_health(args.cluster, args.task_arns),
            args.container,
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        details = getattr(exc, "stderr", None)
        if details:
            print(details, file=sys.stderr, end="" if details.endswith("\n") else "\n")
        print(f"ECS health verification failed: {exc}", file=sys.stderr)
        return 2
    if not healthy:
        print("ECS container did not become healthy before timeout.", file=sys.stderr)
        return 1
    print("ECS container health: HEALTHY; container status: RUNNING")
    return 0


if __name__ == "__main__":
    sys.exit(main())
