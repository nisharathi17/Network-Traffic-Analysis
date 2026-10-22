"""Machine learning anomaly detector using Isolation Forest for network traffic flows.

This module provides unsupervised / semi-supervised anomaly detection on network
flow feature vectors extracted by `flow_features.py`.

Anomaly Score & Prediction Semantics:
-------------------------------------
- `prediction`: Either 'anomaly' or 'normal'.
- `is_anomaly`: Boolean (True if anomalous, False if normal).
- `anomaly_score`: A continuous measure of abnormality based on Isolation Forest
  path length. In this detector, it is inverted such that HIGHER values indicate
  GREATER abnormality (more isolated sample).
- `decision_function`: The raw scikit-learn decision function value.
  Values < 0 are classified as anomalies; values >= 0 are classified as normal.
- IMPORTANT: The anomaly score is an unbounded relative isolation metric,
  NOT a probability. It does NOT represent the probability of an attack and must
  never be interpreted as a percentage or confidence score.
"""

import math
from typing import Any, Dict, List, Optional, Sequence, Union

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except ImportError:
    IsolationForest = None  # type: ignore
    SKLEARN_AVAILABLE = False

# Default random seed for reproducibility
DEFAULT_RANDOM_STATE = 42

# Default contamination rate: expected proportion of outliers in the data
DEFAULT_CONTAMINATION = 0.01

# Expected number of numerical features from flow_features module
EXPECTED_FEATURE_COUNT = 6

FEATURE_NAMES = (
    "packet_count",
    "total_bytes",
    "flow_duration",
    "packets_per_second",
    "bytes_per_second",
    "tcp_syn_count",
)


def validate_feature_vector(
    vector: Sequence[Any],
    expected_features: int = EXPECTED_FEATURE_COUNT,
) -> List[float]:
    """Validate a single feature vector.

    Args:
        vector: 1D sequence of numerical feature values.
        expected_features: Expected number of elements.

    Returns:
        List of validated float values.

    Raises:
        TypeError: If vector is not a sequence or contains non-numeric data.
        ValueError: If shape is incompatible, empty, or contains non-finite numbers (NaN/Inf).
    """
    if not isinstance(vector, (list, tuple)):
        raise TypeError(f"Feature vector must be a list or tuple, got {type(vector).__name__}")

    if len(vector) != expected_features:
        raise ValueError(
            f"Incompatible feature vector dimension: expected {expected_features} features, got {len(vector)}"
        )

    validated: List[float] = []
    for i, val in enumerate(vector):
        # In Python, bool is a subclass of int (True == 1), so explicitly disallow bools
        if isinstance(val, bool) or val is None:
            raise TypeError(
                f"Feature vector element at index {i} must be a number, got {type(val).__name__}: {val!r}"
            )

        if not isinstance(val, (int, float)):
            raise TypeError(
                f"Feature vector element at index {i} must be numeric, got {type(val).__name__}: {val!r}"
            )

        float_val = float(val)
        if not math.isfinite(float_val):
            raise ValueError(
                f"Feature vector element at index {i} is non-finite (NaN or Inf): {val}"
            )

        validated.append(float_val)

    return validated


def validate_feature_matrix(
    matrix: Any,
    expected_features: int = EXPECTED_FEATURE_COUNT,
    allow_empty: bool = False,
) -> List[List[float]]:
    """Validate a 2D matrix of feature vectors.

    Args:
        matrix: 2D sequence of feature vectors.
        expected_features: Expected number of features per vector.
        allow_empty: Whether an empty list of vectors is permissible.

    Returns:
        List of validated float vectors.

    Raises:
        TypeError: If matrix is not a 2D sequence or contains non-numeric data.
        ValueError: If matrix is empty (when not allow_empty), non-2D, or has invalid values.
    """
    if matrix is None:
        raise ValueError("Feature matrix cannot be None")

    if not isinstance(matrix, (list, tuple)):
        raise TypeError(f"Feature matrix must be a list or tuple, got {type(matrix).__name__}")

    if len(matrix) == 0:
        if allow_empty:
            return []
        raise ValueError("Training data must not be empty.")

    # Guard against accidental 1D vector passed where 2D matrix was expected
    if isinstance(matrix[0], (int, float)) and not isinstance(matrix[0], (list, tuple)):
        raise ValueError(
            "Incompatible input shape: expected a 2D sequence of feature vectors (n_samples, n_features), "
            "but received a 1D sequence of numbers."
        )

    validated_matrix: List[List[float]] = []
    for row_idx, row in enumerate(matrix):
        try:
            validated_row = validate_feature_vector(row, expected_features=expected_features)
            validated_matrix.append(validated_row)
        except (TypeError, ValueError) as err:
            raise type(err)(f"Validation error at sample row {row_idx}: {err}") from err

    return validated_matrix


class IsolationForestDetector:
    """Isolation Forest anomaly detector for network flow features.

    Trains an ensemble of isolation trees on normal flow feature vectors to identify
    anomalous flows that deviate significantly from baseline profile.
    """

    def __init__(
        self,
        contamination: Union[float, str] = DEFAULT_CONTAMINATION,
        random_state: Optional[int] = DEFAULT_RANDOM_STATE,
        n_estimators: int = 100,
        max_samples: Union[int, float, str] = "auto",
        estimator: Optional[Any] = None,
    ) -> None:
        """Initialize the Isolation Forest detector.

        Args:
            contamination: The proportion of expected outliers in the data, or 'auto'.
                Controls the decision threshold offset. Lower values mean only severe
                outliers will be flagged as anomalies.
            random_state: Fixed random seed for deterministic tree generation.
            n_estimators: Number of isolation trees in the ensemble.
            max_samples: Number of samples to draw to train each tree.
            estimator: Optional pre-configured or mock estimator instance. If None,
                uses `sklearn.ensemble.IsolationForest`.
        """
        self._validate_contamination(contamination)
        self.contamination = contamination
        self.random_state = random_state
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.is_fitted_ = False
        self.estimator_ = estimator

    @staticmethod
    def _validate_contamination(contamination: Union[float, str]) -> None:
        """Validate contamination parameter."""
        if isinstance(contamination, str):
            if contamination != "auto":
                raise ValueError(f"Contamination string must be 'auto', got {contamination!r}")
            return

        if not isinstance(contamination, (int, float)) or isinstance(contamination, bool):
            raise TypeError(f"Contamination must be a float or 'auto', got {type(contamination).__name__}")

        if not (0.0 < float(contamination) <= 0.5):
            raise ValueError(
                f"Contamination must be in the range (0.0, 0.5], got {contamination}"
            )

    def fit(self, training_vectors: Any) -> "IsolationForestDetector":
        """Fit the Isolation Forest model on normal baseline feature vectors.

        Args:
            training_vectors: 2D array-like of shape (n_samples, 6) containing feature
                vectors representing normal network traffic.

        Returns:
            self: The fitted detector instance.

        Raises:
            ImportError: If scikit-learn is not installed and no custom estimator is provided.
            ValueError: If training data is empty, non-finite, or has incompatible shapes.
            TypeError: If training data contains invalid types.
        """
        validated_X = validate_feature_matrix(training_vectors, allow_empty=False)

        if self.estimator_ is None:
            if not SKLEARN_AVAILABLE:
                raise ImportError(
                    "scikit-learn is required to use IsolationForestDetector. "
                    "Please install it via 'pip install scikit-learn' or 'pip install -r requirements.txt'."
                )
            self.estimator_ = IsolationForest(
                n_estimators=self.n_estimators,
                max_samples=self.max_samples,
                contamination=self.contamination,
                random_state=self.random_state,
            )

        self.estimator_.fit(validated_X)
        self.is_fitted_ = True
        return self

    def score_vectors(self, vectors: Any) -> List[Dict[str, Any]]:
        """Evaluate feature vectors and return anomaly predictions and scores.

        Args:
            vectors: 2D array-like of shape (n_samples, 6).

        Returns:
            List of dictionaries for each flow:
                - is_anomaly (bool): True if classified as an anomaly.
                - prediction (str): 'anomaly' or 'normal'.
                - anomaly_score (float): Continuous abnormality score (higher = more anomalous).
                  Note: this is an isolation score, NOT an attack probability.
                - decision_function (float): Raw model decision score (< 0 is anomaly).
        """
        if not self.is_fitted_:
            raise ValueError("The detector has not been fitted yet. Call fit() before scoring.")

        validated_X = validate_feature_matrix(vectors, allow_empty=True)
        if len(validated_X) == 0:
            return []

        # Decision function: negative values indicate outliers/anomalies, positive indicate inliers.
        # Anomaly score: negated decision function so higher score = more anomalous.
        raw_decision = self.estimator_.decision_function(validated_X)

        results: List[Dict[str, Any]] = []
        for df_val in raw_decision:
            score = -float(df_val)
            is_anomaly = bool(df_val < 0.0)
            results.append({
                "is_anomaly": is_anomaly,
                "prediction": "anomaly" if is_anomaly else "normal",
                "anomaly_score": score,
                "decision_function": float(df_val),
            })

        return results

    def predict(self, vectors: Any) -> List[Dict[str, Any]]:
        """Alias for score_vectors to score and predict anomalies on input feature vectors."""
        return self.score_vectors(vectors)


def train_isolation_forest(
    training_vectors: Any,
    contamination: Union[float, str] = DEFAULT_CONTAMINATION,
    random_state: Optional[int] = DEFAULT_RANDOM_STATE,
    n_estimators: int = 100,
    estimator: Optional[Any] = None,
) -> IsolationForestDetector:
    """Convenience function to train an Isolation Forest detector on normal vectors.

    Args:
        training_vectors: 2D list of shape (n_samples, 6) containing normal flows.
        contamination: Expected proportion of outliers (default 0.01).
        random_state: Fixed random seed for reproducibility.
        n_estimators: Number of trees.
        estimator: Optional mock or custom estimator instance.

    Returns:
        Fitted IsolationForestDetector instance.
    """
    detector = IsolationForestDetector(
        contamination=contamination,
        random_state=random_state,
        n_estimators=n_estimators,
        estimator=estimator,
    )
    detector.fit(training_vectors)
    return detector


def score_flow_vectors(
    detector: IsolationForestDetector,
    vectors: Any,
) -> List[Dict[str, Any]]:
    """Score a sequence of flow feature vectors using a fitted detector."""
    return detector.predict(vectors)
