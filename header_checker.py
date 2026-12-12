import requests

url = "https://example.com"

response = requests.get(url, timeout=10)

headers = response.headers

security_headers = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security"
]

print("Website:", url)
print("\nSecurity Header Analysis")

for header in security_headers:
    if header in headers:
        print("[PRESENT]", header)
    else:
        print("[MISSING]", header)