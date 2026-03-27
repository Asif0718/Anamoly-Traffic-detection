# ============================================================
# TRAIN RANDOM FOREST ON HTTP ATTACK DATASET
# ============================================================

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
import joblib
import json
import matplotlib.pyplot as plt
import seaborn as sns

print(" Loading HTTP attack dataset...")
df = pd.read_csv('http_attack_dataset.csv')

print(f" Dataset loaded: {len(df)} samples")
print(f"   Normal: {(df['label']==0).sum()}")
print(f"   Attacks: {(df['label']==1).sum()}")

# Separate features and labels
X = df.drop('label', axis=1)
y = df['label']

# Train-test split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print(f"\n Training set: {len(X_train)} samples")
print(f" Test set: {len(X_test)} samples")

# Train Random Forest
print("\n Training Random Forest...")
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_split=5,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=-1,
    verbose=1
)

model.fit(X_train, y_train)
print(" Training completed!")

# Predictions
print("\n Making predictions...")
y_pred = model.predict(X_test)
y_pred_proba = model.predict_proba(X_test)[:, 1]

# Evaluation
print("\n" + "="*60)
print(" MODEL PERFORMANCE")
print("="*60)
print(classification_report(y_test, y_pred, target_names=['Normal', 'Attack']))

# Confusion Matrix
cm = confusion_matrix(y_test, y_pred)
plt.figure(figsize=(8, 6))
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
            xticklabels=['Normal', 'Attack'],
            yticklabels=['Normal', 'Attack'])
plt.xlabel('Predicted')
plt.ylabel('Actual')
plt.title('Confusion Matrix - HTTP Attack Detection')
plt.savefig('confusion_matrix_http.png', dpi=150, bbox_inches='tight')
print("✅ Confusion matrix saved: confusion_matrix_http.png")

# ROC-AUC
roc_auc = roc_auc_score(y_test, y_pred_proba)
accuracy = (y_pred == y_test).mean()

print(f"\n🎯 Performance Metrics:")
print(f"   Accuracy: {accuracy:.2%}")
print(f"   ROC-AUC: {roc_auc:.4f}")

# Feature Importance
feature_importance = pd.DataFrame({
    'feature': X.columns,
    'importance': model.feature_importances_
}).sort_values('importance', ascending=False)

print(f"\n Top 10 Important Features:")
print(feature_importance.head(10).to_string(index=False))

# Plot feature importance
plt.figure(figsize=(10, 8))
top_features = feature_importance.head(15)
plt.barh(top_features['feature'], top_features['importance'])
plt.xlabel('Importance')
plt.title('Top 15 Feature Importance - HTTP Attack Detection')
plt.gca().invert_yaxis()
plt.tight_layout()
plt.savefig('feature_importance_http.png', dpi=150, bbox_inches='tight')
print(" Feature importance saved: feature_importance_http.png")

# Save model
print("\n Saving model...")
joblib.dump(model, 'models/random_forest_http.pkl')
print(" Model saved: models/random_forest_http.pkl")

# Save feature names
with open('models/http_feature_names.txt', 'w') as f:
    f.write('\n'.join(X.columns))
print(" Feature names saved: models/http_feature_names.txt")

# Save config
config = {
    'model': 'RandomForest',
    'type': 'HTTP_Attack_Detection',
    'accuracy': float(accuracy),
    'roc_auc': float(roc_auc),
    'n_estimators': 100,
    'max_depth': 20,
    'training_samples': len(X_train),
    'test_samples': len(X_test),
    'features': len(X.columns),
    'feature_names': list(X.columns)
}

with open('models/config_http.json', 'w') as f:
    json.dump(config, f, indent=2)
print(" Config saved: models/config_http.json")

print("\n" + "="*60)
print("🎉 HTTP ATTACK MODEL TRAINING COMPLETED!")
print("="*60)
