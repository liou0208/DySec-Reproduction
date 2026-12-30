"""Per-column sparse encoding. Only Pipeline.fit learns any vocabulary/scaling."""
import ast
import re
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MinMaxScaler
from sklearn.utils.validation import check_is_fitted
from src.feature_schema import numeric_features

def operation_tokens(value):
    """Comma-separated operation names or Python/JSON list strings, never eval."""
    if isinstance(value, (list, tuple, set)):
        values = value
    elif value is None or pd.isna(value):
        return []
    else:
        text = str(value).strip()
        if not text or text.lower() in ('nan', 'none', 'null', '<na>'):
            return []
        if text[:1] in ('[', '('):
            try:
                values = ast.literal_eval(text)
            except (ValueError, SyntaxError) as exc:
                raise ValueError(f'Malformed operation list: {text[:80]}') from exc
            if not isinstance(values, (list, tuple, set)):
                raise ValueError('Expected operation list')
        else:
            values = text.split(',')
    tokens = {str(v).strip().strip("'\"") for v in values}
    tokens.discard('')
    if any(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', token) is None for token in tokens):
        raise ValueError(f'Invalid operation token: {sorted(tokens)}')
    return sorted(tokens)

class SparsePreprocessor(TransformerMixin, BaseEstimator):
    def __init__(self, features):
        self.features = features

    def _check(self, x):
        if not isinstance(x, pd.DataFrame) or list(x.columns) != list(self.features):
            raise ValueError('Input columns/order must exactly match the saved raw feature schema')

    def fit(self, x, y=None):
        self._check(x)
        self.feature_names_in_ = np.asarray(self.features, dtype=object)
        self.n_features_in_ = len(self.features)
        self.fit_rows_ = len(x)
        self.numeric_ = [c for c in self.features if c in numeric_features()]
        self.encoders_, names = {}, []
        if self.numeric_:
            self.numeric_pipeline_ = Pipeline([('imputer', SimpleImputer(strategy='constant', fill_value=0, keep_empty_features=True)), ('scale', MinMaxScaler())])
            self.numeric_pipeline_.fit(x[self.numeric_])
            names.extend(self.numeric_)
        for col in self.features:
            if col in self.numeric_:
                continue
            ops = col.startswith('SysCall__')
            vec = CountVectorizer(analyzer=operation_tokens, binary=True, lowercase=False, dtype=np.float64) if ops else CountVectorizer(ngram_range=(2, 3), dtype=np.float64)
            # CountVectorizer.decode runs before a callable analyzer; it rejects NaN.
            values = x[col].fillna('').astype(str)
            try:
                vec.fit(values)
            except ValueError as exc:
                if 'empty vocabulary' not in str(exc):
                    raise
                vec = None
            self.encoders_[col] = vec
            names.extend([f'{col}::{token}' for token in vec.get_feature_names_out()] if vec is not None else [f'{col}::<empty_vocabulary_zero>'])
        self.output_names_ = np.asarray(names, dtype=object)
        return self

    def transform(self, x):
        check_is_fitted(self, 'encoders_')
        self._check(x)
        parts = []
        if self.numeric_:
            parts.append(sparse.csr_matrix(self.numeric_pipeline_.transform(x[self.numeric_])))
        for col, vec in self.encoders_.items():
            values = x[col].fillna('').astype(str)
            parts.append(vec.transform(values) if vec is not None else sparse.csr_matrix((len(x), 1)))
        return sparse.hstack(parts, format='csr')

    def get_feature_names_out(self, input_features=None):
        check_is_fitted(self, 'output_names_')
        return self.output_names_.copy()
