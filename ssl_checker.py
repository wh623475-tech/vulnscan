import ssl
import socket
import certifi
from datetime import datetime, timezone
from urllib.parse import urlsplit

url = input("Enter website URL: ").strip()

if not url.startswith(("https://", "http://")):
    url = "https://" + url

hostname = urlsplit(url).hostname

if not hostname:
    print("Invalid website URL.")
else:
    try:
        context = ssl.create_default_context(cafile=certifi.where())

        with socket.create_connection(
            (hostname, 443), timeout=10
        ) as connection:

            with context.wrap_socket(
                connection, server_hostname=hostname
            ) as secure_connection:

                certificate = secure_connection.getpeercert()

        expiry_timestamp = ssl.cert_time_to_seconds(
            certificate["notAfter"]
        )

        expiry_date = datetime.fromtimestamp(
            expiry_timestamp, timezone.utc
        )

        remaining = expiry_date - datetime.now(timezone.utc)

        print("\n===== SSL CERTIFICATE REPORT =====")
        print("Website:", hostname)
        print("Certificate issuer:", certificate.get("issuer"))
        print("Valid until:", expiry_date)
        print("Days remaining:", remaining.days)

        if remaining.total_seconds() < 0:
            print("[WARNING] Certificate has expired.")
        else:
            print("[OK] Certificate is currently valid.")

    except (OSError, ssl.SSLError, ValueError, KeyError) as error:
        print("\nCould not verify SSL certificate.")
        print("Error:", error)