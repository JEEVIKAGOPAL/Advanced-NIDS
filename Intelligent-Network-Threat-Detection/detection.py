import os, json, joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.preprocessing import LabelEncoder

MODEL_DIR="data/models"
os.makedirs(MODEL_DIR, exist_ok=True)
CLASSIFIER=os.path.join(MODEL_DIR,"classifier.joblib")
ANOMALY=os.path.join(MODEL_DIR,"anomaly.joblib")
METRICS=os.path.join(MODEL_DIR,"metrics.json")
LABELS=("label","class","attack","target","category")

def feature_frame(df):
    x=df.drop(columns=[c for c in df.columns if c in LABELS or c in {"timestamp","src_ip","dst_ip","source_ip","destination_ip","flow_id","id"}], errors="ignore").copy()
    x=x.select_dtypes(include=["number","bool"])
    if x.empty:
        x=pd.DataFrame({"duration":[0]*len(df), "packet_count":[0]*len(df)})
    return x.replace([np.inf,-np.inf],np.nan).fillna(0)

def label_column(df):
    for c in LABELS:
        if c in df.columns: return c
    return None

def train_models(df):
    label=label_column(df)
    if not label: raise ValueError("A labelled dataset is required. Add a 'label' or 'class' column.")
    x=feature_frame(df); y=df[label].astype(str).str.strip()
    if y.nunique()<2: raise ValueError("Training requires at least two label classes.")
    if len(df)<10: raise ValueError("At least 10 rows are required for a basic train/test split.")
    strat=y if y.value_counts().min()>=2 else None
    x_train,x_test,y_train,y_test=train_test_split(x,y,test_size=0.25,random_state=42,stratify=strat)
    model=RandomForestClassifier(n_estimators=160,random_state=42,class_weight="balanced",n_jobs=-1)
    model.fit(x_train,y_train)
    pred=model.predict(x_test)
    metrics={"accuracy":round(float(accuracy_score(y_test,pred)),4),
             "precision_weighted":round(float(precision_score(y_test,pred,average="weighted",zero_division=0)),4),
             "recall_weighted":round(float(recall_score(y_test,pred,average="weighted",zero_division=0)),4),
             "f1_weighted":round(float(f1_score(y_test,pred,average="weighted",zero_division=0)),4),
             "confusion_matrix":confusion_matrix(y_test,pred,labels=model.classes_).tolist(),
             "classes":[str(v) for v in model.classes_],"test_records":len(y_test)}
    model.fit(x,y)
    joblib.dump({"model":model,"columns":list(x.columns)},CLASSIFIER)
    anomaly=IsolationForest(contamination="auto",random_state=42)
    anomaly.fit(x)
    joblib.dump({"model":anomaly,"columns":list(x.columns)},ANOMALY)
    with open(METRICS,"w") as f: json.dump(metrics,f,indent=2)
    return metrics

def load_metrics():
    if os.path.exists(METRICS):
        try:
            with open(METRICS) as f:return json.load(f)
        except Exception: pass
    return {}

def align_features(x, columns):
    return x.reindex(columns=columns,fill_value=0)

def predict_frame(df):
    x=feature_frame(df)
    pred="Untrained"
    if os.path.exists(CLASSIFIER):
        pack=joblib.load(CLASSIFIER); pred=pack["model"].predict(align_features(x,pack["columns"]))
    anomaly="Unchecked"
    if os.path.exists(ANOMALY):
        pack=joblib.load(ANOMALY)
        vals=pack["model"].predict(align_features(x,pack["columns"]))
        anomaly=["Anomaly" if v==-1 else "Normal" for v in vals]
    out=df.copy()
    out["prediction"]=pred
    out["anomaly"]=anomaly
    out["risk_score"]=[0.9 if str(p).lower() not in ("normal","benign","0") else (0.7 if a=="Anomaly" else 0.1) for p,a in zip(pred,anomaly)]
    return out
