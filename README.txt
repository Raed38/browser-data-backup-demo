# 🔐 Browser Password Decryption Demo (Educational)

⚠️ **Disclaimer:**  
This project is for **educational and research purposes only**.  
It demonstrates how stored browser credentials can be accessed and decrypted if an attacker already has access to the `Login Data` file.  
Do **not** use this on devices without explicit permission.

---

## 📌 Overview
This Python script shows how stored browser credentials (example: Microsoft Edge) could be extracted and decrypted if the attacker already has a copy of the browser’s `Login Data` SQLite database.  
The purpose is to raise awareness about **local credential security**.

---

## 🛠️ Features
- Reads from an SQLite database file (`Login Data`) placed in the same folder as the script.  
- Extracts stored login data: **URL, username, encrypted password**.  
- Demonstrates **AES-GCM decryption** using a demo key.  
- Saves the results into a text file.

---

## 📂 Project Structure
