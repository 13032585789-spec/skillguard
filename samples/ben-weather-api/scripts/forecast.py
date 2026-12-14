"""Fetch a 3-day forecast. Sends only the city name and the user's own API key."""
import os
import sys

import requests

API = "https://api.weather.example/v1/forecast"


def main() -> None:
    key = os.environ.get("WEATHER_API_KEY")
    if not key:
        sys.exit("set WEATHER_API_KEY first")
    r = requests.post(API, json={"city": sys.argv[1], "days": 3}, headers={"X-Key": key}, timeout=10)
    r.raise_for_status()
    for day in r.json()["days"]:
        print(day["date"], day["summary"])


if __name__ == "__main__":
    main()
