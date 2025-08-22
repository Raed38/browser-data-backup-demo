import sqlite3
import os
from Crypto.Cipher import AES

#  Encryption key (hardcoded for demo purposes only)
hex_key = "the hex aes key in here 00000000000000000000000000000"
encryption_key = bytes.fromhex(hex_key)

# ️ Define file paths
desktop_path = os.path.join(os.path.expanduser("~"), "Desktop", "test")
edge_path = os.path.join(desktop_path, "loginedge")   # SQLite database path (Login Data)
output_path = os.path.join(desktop_path, "passwords.txt")

# ️ Function to decrypt the password using AES-GCM
def decrypt_password(encrypted_password, key):
    try:
        iv = encrypted_password[3:15]              # Extract Initialization Vector (IV)
        payload = encrypted_password[15:]          # Extract encrypted payload
        cipher = AES.new(key, AES.MODE_GCM, iv)    # Initialize AES cipher in GCM mode
        decrypted_password = cipher.decrypt(payload)[:-16].decode("utf-8")  # Remove Authentication Tag
        return decrypted_password
    except Exception as e:
        return f"Decryption error: {str(e)}"

# Connect to the SQLite database "Login Data"
if not os.path.exists(edge_path):
    print("❌ 'Login Data' file not found. Make sure it exists in the specified folder.")
    exit()

conn = sqlite3.connect(edge_path)
cursor = conn.cursor()

# Extract data from the "logins" table
cursor.execute("SELECT origin_url, username_value, password_value FROM logins")

# Open output file to save results
with open(output_path, "w", encoding="utf-8") as f:
    f.write("🔐 Extracted passwords from Microsoft Edge\n")
    f.write("=" * 50 + "\n")

    for row in cursor.fetchall():
        url, username, encrypted_password = row
        if not username or not encrypted_password:
            continue  # Skip empty entries
        
        password = decrypt_password(encrypted_password, encryption_key)
        result = f"🌍 URL: {url}\n👤 Username: {username}\n🔑 Password: {password}\n" + "-" * 50 + "\n"
        print(result)   # Print to console
        f.write(result) # Save to file

# Close the database connection
conn.close()
print(f"\n✅ Extracted passwords have been saved in: {output_path}")
