import requests

url = "https://example.com"

response = requests.get(url, timeout=10)

print("Website:", url)
print("Status Code:", response.status_code)
print("Website is reachable!")