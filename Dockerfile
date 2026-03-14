# Use the same slim base to keep it lightweight
FROM python:3.12-slim

WORKDIR /app

# Install the specific dependencies for this app
# Adding 'duo_client' assuming it's part of this specific container's bloat
RUN pip install --no-cache-dir flask ldap3 duo_client pycryptodome

# Copy EVERYTHING from your local folder into the container
# This automatically includes app.py, the templates/ folder, and the static/ folder
COPY . .

# Enrollment app usually runs on 5000 (Reset app was 5001)
EXPOSE 5000

CMD ["python", "app.py"]

