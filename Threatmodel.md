# Threat Model

# Defence:

    A web app in which a user can enter a URL into a field. The FastAPI backend processses the URL as text (webpage doesnt load) using a trained model to classify whether its phishing or legitimate with a confidence score and keeps track of each classification through a history in SQLite that the user can search.

# Who would want to attack the application

    A Phisher: Running websites for phishing who wants their links to appear genuine.

# What would are they aiming to achieve

    Avoid Detector: Get the malicious URL marked as safe, through manipulation and resubmission until it is acceped, or understandign how the apllication and system functions.

    Access or Manipulate Stored Information: Access or modify the history of visited URLs, or gain access to any other data stored in the database.

# What can they actually do to it?

    - Send one deliberately expensive request and show that other requests are still answered promptly, then send many at once and show the application breaksdown with the excess with freezing.

    -Put SQL into the history search to read tables they shouldn’t see (SQL Injection).

    -probe the system to see where it changes its decision.

## Which section 2.7 risks our design has

| Risk | Applies? | Why |
|---|---|---|
| Denial of service | **Yes, chosen** | All request runs a model, costs far more than sending the request, URL checks can include slow patterns. |
| SQL injection | **Yes, chosen** | All checks will be stored in SQLite and allow users to search and sort, thereby allowing users' inputs to reach the query. |
| Missing rate limiting | Yes, not chosen | Applies to all APIs. Our denial of service defense limits the amount of processing performed concurrently; it is based on requests rather than clients. |
| Unsafe model loading | Yes, not chosen | The model is a joblib file. own repository, not download. |
| Misconfiguration and dependencies | Yes, not chosen | Applied to the entire application. Proper hygiene is implemented: precise CORS origin, file size limit, one error format without stack trace, pinned dependencies. |
| Command injection | No | The back end never runs a system command. |
| SSRF | No | The URL is analysed as plain text without any fetching process. No WHOIS and no page lookup is performed. |
| Unsafe file upload | No | This application takes in no files; it takes in just URL strings. |
| Broken access control | No | No usernames or login are required. History is segmented according to a session ID that is created by the browser and does not involve any form of authentication. |

## How this shaped our choices

The realistic countermeasures by the phisher against the service are the overwhelming of the service and exploiting the one component which interacts with the database, and hence we opted for denial of service and SQL injection attacks as the two threats.
