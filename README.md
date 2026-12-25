Sentinel AI — Scam & Phishing Analyzer

An AI-powered security analyzer that detects potential phishing, scams, and social engineering patterns in suspicious messages.

<p align="center">
  <strong>Python · Flask · Google Gemini · HTML · CSS · JavaScript</strong>
</p>

Live Demo

Try Sentinel AI — Launch Web Application

https://sentinel-ai-scam-analyzer.onrender.com

Note: The application is hosted on Render's free tier. After a period of inactivity, the service may take 50 seconds or more to respond while starting up.

Project Overview

Sentinel AI is a web-based security analysis tool that combines rule-based detection with Generative AI to identify suspicious patterns in messages.

Users can submit emails, SMS messages, WhatsApp messages, job offers, and other communications to receive a threat assessment, contextual security analysis, and recommended safety actions.

The application aims to improve cybersecurity awareness by explaining why a message may be suspicious rather than simply labeling it as safe or malicious.

Features

Rule-Based Security Detection: Identifies warning patterns involving urgency, account threats, credential requests, advance fees, and suspicious URLs.

Generative AI Analysis: Uses Google Gemini to analyze message context and explain potential security risks.

Threat Classification: Categorizes messages as Likely Phishing, Suspicious, Inconclusive, or No Known Threat Found.

Risk Severity Assessment: Displays estimated threat severity based on the analysis.

Security Indicator Grouping: Organizes detected indicators into Social Engineering, Suspicious Verification, and Link Security.

URL Assessment: Examines visible URL structures for potential warning signs, including unencrypted HTTP and deceptive keywords.

Evidence-Based Analysis: Presents suspicious patterns and contextual explanations.

Safety Recommendations: Provides actionable guidance to help users respond cautiously.

Interactive Dashboard: Displays findings through a clear and user-friendly web interface.

API Error Handling: Includes retry logic to handle temporary AI service failures.

Technology Stack

Technology

Purpose

Python

Application logic and rule-based detection

Flask

Backend web framework and API

Google Gemini API

Contextual AI security analysis

HTML

Dashboard structure

CSS

Interface styling

JavaScript

Dashboard interactions

JSON

Test dataset and evaluation results

Gunicorn

Production WSGI server

Application Workflow

Select the type of message to analyze.

Submit the message through the web dashboard.

Rule-based checks identify potential security indicators.

Google Gemini performs contextual security analysis.

The application combines the findings and generates a threat assessment.

The dashboard displays the verdict, estimated severity, evidence, limitations, and recommended safety actions.

Evaluation Results

The application was evaluated using 30 synthetic messages, including phishing scenarios and legitimate communications.

Metric

Result

Test Messages

30

Correct Predictions

29

Accuracy

96.67%

Precision

100%

Recall

93.33%

F1 Score

96.55%

API Success Rate

100%

These results represent performance on a small synthetic test dataset and should not be interpreted as verified real-world detection accuracy.

Project Structure

Sentinel-AI-Scam-Analyzer/
├── app.py
├── evaluate.py
├── requirements.txt
├── test_dataset.json
├── evaluation_results.json
├── .gitignore
└── templates/
    └── index.html

Run Locally

1. Clone the Repository

git clone https://github.com/aleenanajeem/Sentinel-AI-Scam-Analyzer.git
cd Sentinel-AI-Scam-Analyzer

2. Install Dependencies

pip install -r requirements.txt

3. Configure the Gemini API Key

Create a .env file in the project root directory:

GEMINI_API_KEY=your_api_key_here

Obtain an API key through Google AI Studio.

Never upload the .env file or expose your API key on GitHub.

4. Start the Application

py app.py

Open the application in your browser:

http://127.0.0.1:5000

Limitations

Sentinel AI is an educational cybersecurity prototype, not a commercial security product.

Analysis is based on submitted message text and visible URL structure.

The application does not perform live domain reputation checks, domain ownership verification, or network traffic analysis.

AI-generated classifications may be incorrect.

A No Known Threat Found result does not guarantee that a message is safe.

The evaluation dataset is synthetic and limited in size.

Responsible Use

Do not submit passwords, OTPs, banking credentials, confidential business information, or other sensitive personal data.

Always independently verify suspicious messages through trusted communication channels before taking action.

Project Purpose

This project demonstrates the practical application of Generative AI, backend web development, rule-based security detection, and cybersecurity awareness through an interactive web application.

Developed as an educational portfolio project.

Author: Aleena N

Repository: https://github.com/aleenanajeem/Sentinel-AI-Scam-Analyzer