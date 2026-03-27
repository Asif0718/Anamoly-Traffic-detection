# Cyber Attack Prediction Using Generative AI

## Project Overview
This project demonstrates real-time cyber attack detection using OpenAI's GPT models. It includes a vulnerable Flask web application that logs all requests and analyzes them using Generative AI to detect potential security threats.

## Features
- **Real-time Attack Detection**: Every HTTP request is analyzed by OpenAI GPT
- **Vulnerable Web Application**: Intentionally vulnerable to demonstrate attack detection
- **Attack Simulator**: Python script to simulate various cyber attacks
- **Live Dashboard**: Real-time visualization of threats and analysis
- **Comprehensive Logging**: All requests stored in SQLite database

## Prerequisites
- Python 3.11.14
- OpenAI API Key

## Setup Instructions

### 1. Create Virtual Environment
```bash
python -m venv venv
```

### 2. Activate Virtual Environment
**Windows:**
```bash
venv\Scripts\activate
```

**Linux/Mac:**
```bash
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Set OpenAI API Key
**Windows:**
```bash
set OPENAI_API_KEY=your_api_key_here
```

**Linux/Mac:**
```bash
export OPENAI_API_KEY=your_api_key_here
```

### 5. Run the Application
```bash
python app.py
```

The application will start at: http://127.0.0.1:5000

### 6. Run Attack Simulation (In a separate terminal)
```bash
python attacker.py
```

## Project Structure
```
Cyber_Attack_Prediction_GenAI/
│
├── app.py                  # Main Flask application
├── attacker.py             # Attack simulation script
├── requirements.txt        # Python dependencies
├── README.md              # This file
├── attack_logs.db         # SQLite database (created automatically)
│
├── templates/
│   ├── index.html         # Home page
│   ├── login.html         # Login page (vulnerable)
│   └── dashboard.html     # Admin dashboard
│
└── static/
    └── style.css          # Complete styling
```

## How It Works

1. **Request Interception**: Every request to the Flask app is intercepted by `@app.before_request`
2. **AI Analysis**: Request details are sent to OpenAI GPT for threat analysis
3. **Logging**: Results are stored in SQLite database with threat classification
4. **Visualization**: Dashboard displays all logs with color-coded threat levels

## Attack Types Detected

- SQL Injection
- Cross-Site Scripting (XSS)
- Directory Traversal
- Command Injection
- LDAP Injection
- XML External Entity (XXE)

## Dashboard Access
Visit: http://127.0.0.1:5000/admin-dashboard

The dashboard shows:
- Total requests analyzed
- Safe vs Suspicious vs Critical threats
- Real-time log table with AI analysis
- Auto-refresh every 5 seconds

## Important Notes

⚠️ **Security Warning**: This application is intentionally vulnerable for educational purposes. Never deploy this in production or on a public server.

⚠️ **API Costs**: Each request calls OpenAI API. Monitor your usage to avoid unexpected charges.

## Troubleshooting

**Error: "OpenAI API Key not found"**
- Make sure you've set the OPENAI_API_KEY environment variable

**Error: "Module not found"**
- Ensure virtual environment is activated
- Run `pip install -r requirements.txt` again

**Database locked error**
- Close any SQLite browser tools accessing attack_logs.db
- Restart the Flask application

## Team Information
- **Institution**: Sri Venkateswara College of Engineering
- **Department**: CSE (Cyber Security)
- **Academic Year**: 2025-2026

## License
This project is for educational purposes only.
