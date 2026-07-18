"""
A small, transparent ML classifier: TF-IDF features + Logistic Regression.
Trained on data/sample_emails.csv by default. This is intentionally simple
so it's easy to inspect, retrain on your own labeled data, and explain in a
report or presentation — not meant to be a production-grade model.
"""
import csv
import os
import pickle

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "model.pkl")
DEFAULT_DATA = os.path.join(os.path.dirname(__file__), "..", "data", "sample_emails.csv")


def load_dataset(path=DEFAULT_DATA):
    texts, labels = [], []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            texts.append(row["text"])
            labels.append(1 if row["label"].strip().lower() == "phishing" else 0)
    return texts, labels


def train(path=DEFAULT_DATA, save_path=MODEL_PATH, test_size=0.25, random_state=42):
    texts, labels = load_dataset(path)

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=test_size, random_state=random_state, stratify=labels
    )

    vectorizer = TfidfVectorizer(ngram_range=(1, 2), min_df=1, stop_words="english")
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    clf = LogisticRegression(max_iter=1000)
    clf.fit(X_train_vec, y_train)

    preds = clf.predict(X_test_vec)
    report = classification_report(y_test, preds, target_names=["legit", "phishing"], zero_division=0)
    acc = accuracy_score(y_test, preds)

    with open(save_path, "wb") as f:
        pickle.dump({"vectorizer": vectorizer, "model": clf}, f)

    return {"accuracy": acc, "report": report, "n_train": len(X_train), "n_test": len(X_test)}


def load_model(path=MODEL_PATH):
    with open(path, "rb") as f:
        return pickle.load(f)


def predict_proba(text: str, path=MODEL_PATH) -> float:
    """Returns probability (0-1) that `text` is phishing."""
    bundle = load_model(path)
    vec = bundle["vectorizer"].transform([text])
    proba = bundle["model"].predict_proba(vec)[0]
    # class 1 = phishing
    classes = list(bundle["model"].classes_)
    idx = classes.index(1)
    return float(proba[idx])
