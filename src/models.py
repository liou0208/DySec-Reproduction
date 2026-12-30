from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
from src.common import read_json
from src.feature_schema import REFERENCE
from src.preprocessing import SparsePreprocessor

MODELS = ('random_forest', 'decision_tree', 'linear_svm', 'gradient_boosting')

def estimator(name, threads=4):
    if threads < 1:
        raise ValueError('threads must be positive')
    params = dict(read_json(REFERENCE / 'training_config.json')['parameters'][name])
    # Saved sklearn 1.9 effective sentinel; explicitly retain it for this pinned environment.
    if name == 'random_forest':
        params['n_jobs'] = threads
    cls = dict(random_forest=RandomForestClassifier, decision_tree=DecisionTreeClassifier,
               linear_svm=SVC, gradient_boosting=GradientBoostingClassifier)[name]
    return cls(**params)

def make_pipeline(features, name, threads=4):
    return Pipeline([('preprocess', SparsePreprocessor(features)), ('classifier', estimator(name, threads))])
