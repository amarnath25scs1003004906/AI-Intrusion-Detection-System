import numpy as np
from sklearn.ensemble import IsolationForest
from joblib import dump

# Dummy training data
X = np.random.rand(1000, 4)

model = IsolationForest()
model.fit(X)

dump(model, "model.joblib")
print("Model trained!")