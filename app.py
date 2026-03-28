from flask import Flask, render_template, request
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
import Levenshtein

app = Flask(__name__)

# -------------------------------
# Load dataset & train model
# -------------------------------
data = pd.read_csv("dataset.csv")

X = data[['url_length', 'has_at', 'https', 'has_number', 'has_dash', 'has_suspicious']]
y = data['label']

model = DecisionTreeClassifier()
model.fit(X, y)

# -------------------------------
# Feature extraction
# -------------------------------
def extract_features(url):
    url_length = len(url)
    has_at = 1 if "@" in url else 0
    https = 1 if url.startswith("https") else 0
    has_number = 1 if any(c.isdigit() for c in url) else 0
    has_dash = 1 if "-" in url else 0

    suspicious_words = ['login', 'verify', 'update', 'bank', 'secure']
    has_suspicious = 1 if any(word in url.lower() for word in suspicious_words) else 0

    return [[url_length, has_at, https, has_number, has_dash, has_suspicious]]

# -------------------------------
# Clean domain
# -------------------------------
def get_domain(url):
    url = url.replace("https://", "").replace("http://", "").replace("www.", "")
    return url.split("/")[0]

# -------------------------------
# Typosquatting detection
# -------------------------------
top_domains = [
    "google.com",
    "facebook.com",
    "amazon.com",
    "flipkart.com",
    "yahoo.com",
    "microsoft.com",
    "apple.com"
]

def is_typosquatting(url):
    domain = get_domain(url)

    for real in top_domains:
        distance = Levenshtein.distance(domain, real)

        # Step-by-step logic:
        # If very similar but not exact → suspicious
        if distance <= 2 and domain != real:
            return True

    return False

# -------------------------------
# Routes
# -------------------------------
@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    url = request.form['url']

    # Step 1: Typosquatting check
    if is_typosquatting(url):
        result = "⚠️ Suspicious (Typosquatting Detected)"

    else:
        # Step 2: ML prediction
        features = extract_features(url)
        prediction = model.predict(features)

        if prediction[0] == 1:
            result = "✅ Legitimate Website"
        else:
            result = "⚠️ Malicious Website"

    return render_template('index.html', result=result, url=url)

# -------------------------------
if __name__ == "__main__":
    app.run(debug=True)