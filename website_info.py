import requests

url = "https://example.com"

try:
    response = requests.get(url, timeout=10)

    print("\n===== WEBSITE INFORMATION =====")

    print("Website:", url)

    print("Status Code:", response.status_code)

    print("Final URL:", response.url)

    print("HTTPS Enabled:", response.url.startswith("https://"))

    print("Content Type:", response.headers.get("Content-Type", "Not disclosed"))

    print("Server:", response.headers.get("Server", "Not disclosed"))

except requests.exceptions.RequestException as error:
    print("Website could not be reached.")
    print("Error:", error)