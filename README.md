# Trekking Management App

This is my Flask + SQLite mini project for trekking operations. It has three roles:
- admin
- staff
- user (trekker)

Main things implemented:
- role-based login
- trek creation/edit/delete by admin
- staff assignment and staff-side trek updates
- user booking + cancel flow
- booking history

## Run locally

```bash
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000

## Default admin login

- username: admin
- password: admin123
