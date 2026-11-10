import os
import time
from pathlib import Path
from uuid import UUID

import joblib
import pandas as pd

from fastapi import FastAPI, HTTPException, Query
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.concurrency import run_in_threadpool

from pydantic import BaseModel, Field
from urllib.parse import urlparse

from backend.model.feature_extraction import extract_url_features
from backend.guard import InflightLimiter, host_ok_backtracking, host_ok_linear
from backend.db import Database


# --------------------------------------------------
# File locations
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

MODEL_PATH = BASE_DIR / "model" / "random_forest.pkl"
DATABASE_PATH = BASE_DIR / "data" / "history.db"


# --------------------------------------------------
# Load model ONCE
# --------------------------------------------------

model = joblib.load(MODEL_PATH)


# --------------------------------------------------
# Database
# --------------------------------------------------

database = Database(DATABASE_PATH)


# --------------------------------------------------
# DoS protection
# --------------------------------------------------

inference_limiter = InflightLimiter(int(os.getenv("MAX_INFLIGHT", "3")))

_DEMO_VULNERABLE = {x.strip() for x in os.getenv("DEMO_VULNERABLE", "").split(",")}
DEMO_VULN_SQL = "sql" in _DEMO_VULNERABLE
DEMO_VULN_DOS = "dos" in _DEMO_VULNERABLE
DEMO_DELAY_S = int(os.getenv("DEMO_INFERENCE_DELAY_MS", "0")) / 1000

# --------------------------------------------------
# FastAPI application
# --------------------------------------------------

app = FastAPI(
    title="Phishing URL Detection API",
    description="API for detecting potentially phishing URLs using a trained Random Forest model.",
    version="1.0.0",
)


# --------------------------------------------------
# CORS
# Only allow our React development server
# --------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# --------------------------------------------------
# Pydantic models
# --------------------------------------------------

class PredictionRequest(BaseModel):
    url: str = Field(
        min_length=1,
        max_length=2048,
        examples=["https://example.com"],
    )

    session_id: UUID


class PredictionResponse(BaseModel):
    prediction: str
    confidence: float


class ErrorResponse(BaseModel):
    error: str
    message: str

def run_model(feature_frame):
    """Both model calls, run together in one worker thread."""
    if DEMO_DELAY_S:
        time.sleep(DEMO_DELAY_S)
    return model.predict(feature_frame), model.predict_proba(feature_frame)

# --------------------------------------------------
# Basic API status
# --------------------------------------------------

@app.get(
    "/",
    summary="Check API status",
)
def root():
    return {
        "status": "ok",
        "message": "Phishing URL Detection API is running",
    }


# --------------------------------------------------
# Prediction endpoint
# --------------------------------------------------

@app.post(
    "/predict",
    response_model=PredictionResponse,
    summary="Analyse a URL",
    description="Extracts URL features and uses the trained Random Forest model to classify the URL.",
)
async def predict_url(request: PredictionRequest):

    url = request.url.strip()

    # Parse URL using the same approach as feature extraction.
    parsed = urlparse(url if "://" in url else "//" + url)

    hostname = parsed.hostname or ""

    # Reject malformed/expensive hostnames.
    host_ok = host_ok_backtracking if DEMO_VULN_DOS else host_ok_linear
    if not host_ok(hostname):
        raise HTTPException(
            status_code=400,
            detail="Invalid hostname",
        )

    # DoS protection:
    # refuse excess model inference instead of allowing
    # unlimited expensive requests to queue.
    if not DEMO_VULN_DOS and not inference_limiter.try_acquire():
        raise HTTPException(
            status_code=503,
            detail="Prediction service is currently busy",
        )

    try:

        # Assignment 2 feature extraction
        features = extract_url_features(url)

        feature_frame = pd.DataFrame([features])

        # Run model inference outside the async event loop.
        prediction, probabilities = await run_in_threadpool(
            run_model,
            feature_frame,
        )

        predicted_class = prediction[0]

        class_index = list(model.classes_).index(predicted_class)

        confidence = float(
            probabilities[0][class_index]
        )

        if str(predicted_class).lower() == "phishing":
            label = "phishing"
        else:
            label = "legitimate"
            
        # Store prediction history safely.
        database.add(
            request.session_id,
            url,
            label,
            confidence,
        )

        return PredictionResponse(
            prediction=label,
            confidence=confidence,
        )

    finally:
        if not DEMO_VULN_DOS:
            inference_limiter.release()


# --------------------------------------------------
# Prediction history
# --------------------------------------------------

@app.get(
    "/history",
    summary="Search prediction history",
    description="Returns URL checks belonging to the current session.",
)
def get_history(
    session_id: UUID,
    q: str = Query(default="", max_length=200),
    sort: str = Query(default="id"),
):

    search = database.search_vulnerable if DEMO_VULN_SQL else database.search

    try:
        return search(
            session=session_id,
            q=q,
            sort=sort,
        )

    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid sort option",
        )


# --------------------------------------------------
# Consistent validation errors
# --------------------------------------------------

@app.exception_handler(RequestValidationError)
async def validation_error_handler(request, exc):

    return JSONResponse(
        status_code=422,
        content={
            "error": "validation_error",
            "message": "The submitted request is invalid.",
        },
    )


# --------------------------------------------------
# Consistent HTTP errors
# --------------------------------------------------

@app.exception_handler(HTTPException)
async def http_error_handler(request, exc):

    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": "request_error",
            "message": str(exc.detail),
        },
    )


# --------------------------------------------------
# Unexpected errors
# --------------------------------------------------

@app.exception_handler(Exception)
async def unexpected_error_handler(request, exc):

    # Do NOT expose exception details or stack traces
    # to the client.
    return JSONResponse(
        status_code=500,
        content={
            "error": "internal_server_error",
            "message": "An unexpected server error occurred.",
        },
    )