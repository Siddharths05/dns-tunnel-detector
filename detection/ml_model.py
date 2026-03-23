import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.preprocessing import StandardScaler
import joblib
import os

# Column names that the model uses as features
FEATURES = [
    'entropy',
    'subdomain_length',
    'total_length',
    'label_count',
    'longest_label',
    'query_freq',
    'type_suspicious',
]

MODEL_PATH = 'data/model.pkl'
SCALER_PATH = 'data/scaler.pkl'


def train():
    """
    Train the model from data/train_data.csv and save it to disk.
    Call this once before running the app, or retrain periodically.
    """
    print("[*] Loading training data...")
    df = pd.read_csv('data/train_data.csv')

    X = df[FEATURES]
    y = df['label']   # 0=legit, 1=tunnel

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )


    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled  = scaler.transform(X_test)

    print("[*] Training RandomForestClassifier...")
    model = RandomForestClassifier(
        n_estimators=100,    
        max_depth=10,       
        class_weight='balanced',  
        random_state=42,
        n_jobs=-1,         
    )
    model.fit(X_train_scaled, y_train)

    # Evaluate
    y_pred = model.predict(X_test_scaled)
    print("\n[+] Evaluation results:")
    print(classification_report(y_test, y_pred,
                                target_names=['Legitimate','Tunneling']))

  
    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    print(f"[+] Model saved to {MODEL_PATH}")


# ── Inference ─────────────────────────────────────────────────────

_model = None
_scaler = None

def load_model():
    global _model, _scaler
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError("Model not found. Run train() first.")
    _model  = joblib.load(MODEL_PATH)
    _scaler = joblib.load(SCALER_PATH)
    print("[+] ML model loaded")

def predict(rule_output):
    """
    Takes the dict from rules.run_rules() and returns:
      - ml_score: probability of tunneling (0.0 to 1.0)
      - ml_label: 'Tunneling', 'Suspicious', or 'Legitimate'
    """
    if _model is None:
        load_model()

   
    X = pd.DataFrame([[rule_output[f] for f in FEATURES]], columns=FEATURES)
    X_scaled = _scaler.transform(X)

    
    proba = _model.predict_proba(X_scaled)[0]
    tunnel_prob = round(float(proba[1]), 3)

    if tunnel_prob > 0.75:
        label = 'Tunneling'
    elif tunnel_prob > 0.45:
        label = 'Suspicious'
    else:
        label = 'Legitimate'

    return {'ml_score': tunnel_prob, 'ml_label': label}


if __name__ == '__main__':
    
    train()