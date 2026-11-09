# Threat Model

## Application

The application allows a user to enter a URL into a field. The FastAPI backend processes the URL as text without loading or visiting the webpage.

URL features are extracted and passed to a trained Random Forest model, which classifies the URL as phishing or legitimate and returns a confidence score.

Each classification is also stored in an SQLite database so users can view and search their inspection history.

## Who Would Want to Attack the Application?

A likely attacker is a phisher who operates malicious websites and wants their phishing links to appear legitimate or wants to interfere with the detection service.

## What Would an Attacker Want to Achieve?

### Avoid Detection

An attacker may repeatedly modify and submit a malicious URL to understand how the model behaves and attempt to have a phishing URL classified as legitimate.

### Access Stored Information

An attacker may attempt to manipulate the history search to access information they should not be able to view.

### Disrupt the Service

An attacker may send many requests or deliberately expensive input in an attempt to consume the backend's processing capacity and prevent legitimate users from using the application.

## What Can an Attacker Actually Do?

An attacker can:

- Submit large numbers of URL prediction requests at the same time.
- Submit deliberately crafted input designed to consume unnecessary processing time.
- Submit SQL injection payloads through user-controlled database search input.
- Repeatedly submit modified URLs to observe how the model's prediction changes.

The attacker cannot directly execute operating-system commands or cause the backend to visit submitted URLs because URLs are analysed only as text.

## Section 2.7 Risks

## Section 2.7 Risks

**Denial of Service – Chosen Defence**  
This is a risk because every URL submitted has to go through feature extraction and the machine learning model. If someone sends a large number of requests at the same time, it could put too much load on the backend. We chose this as one of our main defences because of this

**SQL Injection – Chosen Defence**  
Our application stores previous URL checks in an SQLite database and allows users to search through their history. Since the search uses user input, SQL injection is something we needed to protect against

**Missing Rate Limiting – Applies, but not chosen**  
Users can make repeated requests to the API. We did not implement traditional rate limiting for individual users, but our DoS protection limits how many model predictions can be processed at the same time

**Unsafe Model Loading – Applies, but not chosen**  
Our Random Forest model is loaded from a joblib file. The model file comes directly from our own project and users cannot upload or replace it through the application

**Misconfiguration and Dependencies – Applies, but not chosen**  
There is always a risk of incorrect configuration or outdated dependencies in a web application. We reduced this risk by restricting CORS, controlling error responses and keeping the backend dependencies and their versions in requirements.txt

**Command Injection – Does not apply**  
The backend does not run system commands using anything entered by the user

**SSRF – Does not apply**  
The backend does not actually visit the URL that the user enters. The URL is only processed as text and passed through our feature extraction and model

**Unsafe File Upload – Does not apply**  
Our application does not allow users to upload files, so this attack does not apply to our system

**Broken Access Control – Limited risk**  
Our application does not have accounts or a login system. Each browser is given a session ID that is used to separate its inspection history from other sessions. This helps separate the history, but it is not intended to work as a full authentication system

## Chosen Defence 1 – SQL Injection

SQL injection was selected because user-controlled search input interacts with the SQLite history database.

A deliberately vulnerable search function was created to demonstrate how directly inserting user input into an SQL statement can allow an attacker to change the meaning of the query.

The protected implementation uses:

- Parameterised SQL queries
- An allow-list for sortable database columns
- Escaping of LIKE wildcard characters
- Session-specific history

Testing demonstrates that an SQL injection payload can expose information when the vulnerable implementation is used. When the protected implementation is used, the same payload is treated as normal data and does not expose the protected information.

## Chosen Defence 2 – Denial of Service

Denial of service was selected because model inference requires more processing than simply sending an HTTP request.

The application limits the number of model predictions that can run concurrently. When the processing limit has been reached, additional requests can be rejected with an HTTP 503 response rather than allowing requests to build up indefinitely.

Hostname validation is also designed to avoid expensive regular-expression behaviour when processing malicious input.

This helps the application remain responsive when excessive or deliberately expensive requests are submitted.

## How the Threat Model Shaped Our Design

SQL injection and denial of service were selected because they directly relate to the main components exposed by the application.

SQL injection relates to the searchable SQLite inspection history, while denial of service relates to the processing required for URL validation, feature extraction and machine-learning inference.

These risks influenced the use of parameterised database queries, controlled sorting, input validation, efficient hostname validation and concurrent model-processing limits.