# Assignment 3 – Phishing URL Detection System

## Project Overview

This project is a full-stack phishing URL detection application developed for COS30049.

The application allows users to submit a URL through a React frontend. The URL is sent to a FastAPI backend, where URL features are extracted and passed through a trained Random Forest machine-learning model. The prediction and confidence score are then returned to the user.

The application also stores previous URL inspections and includes security controls designed to protect the system from SQL injection and denial-of-service (DoS) attacks.

---

## Technology Stack

### Frontend

- React
- Material UI
- Axios
- Recharts
- React Router

### Backend

- Python
- FastAPI
- Pydantic
- SQLite

### Machine Learning

- Random Forest
- scikit-learn
- pandas
- NumPy
- joblib

---

## Architecture

The application follows a simple full-stack structure:

User → React Frontend → FastAPI Backend → Feature Extraction → Random Forest Model → Prediction and Confidence → React Frontend

The FastAPI backend also connects to an SQLite database to store the user's inspection history.

The machine-learning model is loaded once by the backend rather than being loaded again for every prediction.

---

## URL Features

The Random Forest model uses several features extracted from the submitted URL, including:

- URL length
- Digit count
- Dot count
- Hyphen count
- Special character count
- IP address usage
- HTTPS usage
- Question mark presence
- Subdomain count
- Hostname length
- Path length

---

## Running the Backend

From the main Assignment-3 project folder, install the backend dependencies:

py -m pip install -r backend/requirements.txt

Start the FastAPI server:

py -m uvicorn backend.main:app --reload

Backend address:

http://127.0.0.1:8000

FastAPI documentation:

http://127.0.0.1:8000/docs

---

## Running the Frontend

Open another terminal and move into the frontend folder:

cd frontend

Install the required packages:

npm install

Start the frontend:

npm run dev

The frontend can then be accessed at:

http://localhost:5173

---

## API Endpoints

### POST /predict

This endpoint receives a URL and session ID and returns the model's prediction and confidence score.

Example request:

url: https://www.google.com

session_id: 550e8400-e29b-41d4-a716-446655440000

Example response:

prediction: phishing

confidence: 0.9964

### GET /history

This endpoint retrieves URL inspection history belonging to the current session.

The backend also supports searching and sorting the stored inspection history.

---

## Security Threat Model

Because the application accepts user-controlled input, malicious users could attempt to submit specially crafted data or send excessive requests to the backend.

Some of the main risks considered during development were:

- SQL injection
- Denial-of-service attacks
- Malformed input
- Excessive requests
- Information being exposed through server errors
- Unwanted cross-origin requests

More information about the threat model can be found in Threatmodel.md.

---

## Security Defence 1 – SQL Injection

The application uses an SQLite database to store URL inspection history.

A deliberately vulnerable search function was created for testing purposes. This allowed the group to demonstrate what could happen if user input was directly included inside an SQL query.

The protected version uses:

- Parameterised SQL queries
- An allow-list for sortable database columns
- Escaping of SQL LIKE wildcard characters
- Session-specific inspection history

A canary value was also stored in an internal database table for controlled testing.

Testing showed that malicious SQL input could expose information when the vulnerable implementation was used. The protected implementation instead treats the submitted input as normal data and prevents the information from being exposed.

---

## Security Defence 2 – Denial of Service

The backend also includes protections against denial-of-service attacks and excessive requests.

These protections include:

- Limiting concurrent model predictions
- Rejecting requests when the model reaches its processing limit
- Returning HTTP 503 when the service is busy
- URL and hostname length restrictions
- Efficient hostname validation
- Protection against expensive regular-expression processing

These controls reduce the chance of excessive requests using all of the backend's available processing capacity.

---

## Error Handling

The backend uses consistent error responses so that errors can be handled properly by the frontend.

The application handles status codes including:

- 400 – Invalid request or input
- 422 – Request validation error
- 503 – Service temporarily busy
- 500 – Unexpected internal server error

Internal stack traces and other unnecessary server information are not returned to the frontend.

---

## CORS

Cross-Origin Resource Sharing is restricted to the frontend addresses used by the application.

Allowed frontend addresses:

http://localhost:5173

http://127.0.0.1:5173

---

## Testing

Backend tests are located in:

backend/tests/

All backend tests can be run from the main project folder using:

py -m pytest backend/tests -v

The tests cover areas including:

- Database storage and persistence
- SQL injection protection
- Session isolation
- SQL query parameterisation
- Sort allow-listing
- DoS and concurrency protection
- Hostname validation
- Regular-expression performance

---

## Frontend Features

The frontend includes:

- URL submission and validation
- Loading, success and error states
- Prediction and confidence display
- Inspection history
- History searching
- Prediction confidence visualisation
- Session verdict distribution visualisation
- Responsive mobile layout
- 404 page
- Labelled user inputs

---

## Generative AI Use

Generative AI was used as a supporting tool during the project, mainly to help explain errors, clarify concepts and improve parts of the documentation.

The development and implementation of the application was completed by the group. AI suggestions were only used where helpful and were reviewed and tested before being applied to the project.

---

## Known Limitations

The machine-learning model can produce false positives and false negatives.

The application displays the prediction produced by the trained model and does not manually change predictions for known websites.

---

## Dependencies

The backend dependencies and their exact versions can be found in:

backend/requirements.txt

Frontend dependencies can be found in:

frontend/package.json

---

## References

Harvard-style references used during the development of the project should be listed here.

References may include documentation used for FastAPI, React, scikit-learn and security resources such as OWASP.