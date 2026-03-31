"""
Load Testing - Simulate production traffic
"""

import random
import time
from locust import HttpUser, task, between, events
from locust.runners import MasterRunner

TEST_URLS = [
    "https://www.google.com/search?q=test",
    "https://github.com/user/repo",
    "https://stackoverflow.com/questions/123",
    "https://www.microsoft.com/products/",
    "https://www.apple.com/iphone/",
    "http://g00gle-login.tk/secure",
    "http://paypa1-secure.xyz/verify",
    "https://fake-amazon.com/update",
    "http://malicious-site.xyz/login",
    "https://netfllx-login.com/account",
]


class PhishingScannerUser(HttpUser):
    wait_time = between(0.1, 0.5)

    def on_start(self):
        self.url = random.choice(TEST_URLS)

    @task(10)
    def scan_url(self):
        with self.client.post(
            "/api/v1/analyze-url", json={"url": self.url}, catch_response=True
        ) as response:
            if response.status_code == 200:
                data = response.json()
                if "prediction" in data:
                    response.success()
                else:
                    response.failure("Invalid response format")
            elif response.status_code == 429:
                response.success()
            else:
                response.failure(f"Got status {response.status_code}")

    @task(3)
    def batch_scan(self):
        urls = random.sample(TEST_URLS, 3)
        with self.client.post(
            "/api/v1/analyze-url/batch", json={"urls": urls}, catch_response=True
        ) as response:
            if response.status_code == 200:
                response.success()
            else:
                response.failure(f"Got status {response.status_code}")

    @task(1)
    def health_check(self):
        self.client.get("/api/v1/health")

    @task(1)
    def scan_random_url(self):
        url = f"https://example-{random.randint(1, 1000)}.com/path"


class HighVolumeUser(HttpUser):
    wait_time = between(0.01, 0.1)

    @task
    def rapid_scan(self):
        url = random.choice(TEST_URLS)
        self.client.post("/api/v1/analyze-url", json={"url": url}, timeout=5)


@events.test_start.add_listener
def on_test_start(environment, **kwargs):
    print("Load test starting...")
    print(f"Target host: {environment.host}")


@events.test_stop.add_listener
def on_test_stop(environment, **kwargs):
    print("Load test completed")
    if isinstance(environment.runner, MasterRunner):
        print("Stats collected at master")


if __name__ == "__main__":
    import os

    os.system(
        "locust -f tests/load_test.py --host=http://localhost:8000 --users=100 --spawn-rate=10 --run-time=60s"
    )
