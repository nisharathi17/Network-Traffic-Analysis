"""Unit tests for the Machine Learning Isolation Forest detector module."""

import math
import unittest

from ml_detector import (
    DEFAULT_CONTAMINATION,
    DEFAULT_RANDOM_STATE,
    EXPECTED_FEATURE_COUNT,
    SKLEARN_AVAILABLE,
    IsolationForestDetector,
    score_flow_vectors,
    train_isolation_forest,
    validate_feature_matrix,
    validate_feature_vector,
)


class MockIsolationForestEstimator:
    """Mock scikit-learn IsolationForest estimator for deterministic testing."""

    def __init__(self, random_state=42, contamination=0.01):
        self.random_state = random_state
        self.contamination = contamination
        self.fitted_ = False
        self.baseline_ = None

    def fit(self, X):
        self.fitted_ = True
        # Calculate mean of each feature as a trivial baseline
        n_samples = len(X)
        n_features = len(X[0])
        self.baseline_ = [
            sum(X[r][c] for r in range(n_samples)) / n_samples
            for c in range(n_features)
        ]
        return self

    def decision_function(self, X):
        if not self.fitted_:
            raise RuntimeError("Estimator not fitted.")
        scores = []
        for row in X:
            # Distance from baseline: larger distance = more anomalous = lower decision function
            dist = math.sqrt(sum((r - b) ** 2 for r, b in zip(row, self.baseline_)))
            # If distance exceeds threshold, decision function is negative (anomaly)
            df = 1.0 - (dist / 100.0)
            scores.append(df)
        return scores


class TestMLDetector(unittest.TestCase):

    def setUp(self):
        # 10 synthetic normal flows: moderate packet counts, low SYN counts, normal rates
        self.normal_training_data = [
            [10.0, 600.0, 5.0, 2.0, 120.0, 1.0],
            [12.0, 720.0, 6.0, 2.0, 120.0, 1.0],
            [8.0, 480.0, 4.0, 2.0, 120.0, 1.0],
            [15.0, 900.0, 7.5, 2.0, 120.0, 1.0],
            [9.0, 540.0, 4.5, 2.0, 120.0, 1.0],
            [11.0, 660.0, 5.5, 2.0, 120.0, 1.0],
            [14.0, 840.0, 7.0, 2.0, 120.0, 1.0],
            [10.0, 600.0, 5.0, 2.0, 120.0, 1.0],
            [13.0, 780.0, 6.5, 2.0, 120.0, 1.0],
            [10.0, 600.0, 5.0, 2.0, 120.0, 1.0],
        ]

        # Extreme synthetic anomaly flow: 1000 SYN packets in 0.5s (e.g. SYN flood)
        self.anomaly_flow = [1000.0, 40000.0, 0.5, 2000.0, 80000.0, 1000.0]

    def test_validate_feature_vector_valid(self):
        """Valid vector should pass validation and convert to floats."""
        vec = [10, 600, 5.0, 2.0, 120.0, 1]
        validated = validate_feature_vector(vec)
        self.assertEqual(len(validated), EXPECTED_FEATURE_COUNT)
        self.assertTrue(all(isinstance(x, float) for x in validated))

    def test_validate_feature_vector_invalid_type(self):
        """Non-numeric values or boolean values should raise TypeError."""
        # Non-sequence
        with self.assertRaises(TypeError):
            validate_feature_vector("not a vector")  # type: ignore

        # Contains string
        with self.assertRaises(TypeError):
            validate_feature_vector([10, "600", 5.0, 2.0, 120.0, 1])

        # Contains None
        with self.assertRaises(TypeError):
            validate_feature_vector([10, None, 5.0, 2.0, 120.0, 1])

        # Contains boolean (in Python, isinstance(True, int) is True, must be caught)
        with self.assertRaises(TypeError):
            validate_feature_vector([10, 600, True, 2.0, 120.0, 1])

    def test_validate_feature_vector_incompatible_shape(self):
        """Vectors with incorrect feature count should raise ValueError."""
        with self.assertRaises(ValueError):
            validate_feature_vector([1.0, 2.0, 3.0])  # Too short

        with self.assertRaises(ValueError):
            validate_feature_vector([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0])  # Too long

    def test_validate_feature_vector_non_finite(self):
        """NaN or Inf values must raise ValueError."""
        with self.assertRaises(ValueError):
            validate_feature_vector([10.0, float("nan"), 5.0, 2.0, 120.0, 1.0])

        with self.assertRaises(ValueError):
            validate_feature_vector([10.0, float("inf"), 5.0, 2.0, 120.0, 1.0])

        with self.assertRaises(ValueError):
            validate_feature_vector([10.0, float("-inf"), 5.0, 2.0, 120.0, 1.0])

    def test_validate_feature_matrix_empty(self):
        """Empty training matrix should raise ValueError unless allow_empty is set."""
        with self.assertRaises(ValueError):
            validate_feature_matrix([], allow_empty=False)

        with self.assertRaises(ValueError):
            validate_feature_matrix(None, allow_empty=False)

        self.assertEqual(validate_feature_matrix([], allow_empty=True), [])

    def test_validate_feature_matrix_1d_guard(self):
        """Accidentally passing a 1D vector to matrix validator should raise ValueError."""
        with self.assertRaises(ValueError):
            validate_feature_matrix([1.0, 2.0, 3.0, 4.0, 5.0, 6.0])

    def test_contamination_parameter_validation(self):
        """Contamination must be 'auto' or in the range (0.0, 0.5]."""
        # Valid
        IsolationForestDetector(contamination="auto")
        IsolationForestDetector(contamination=0.05)
        IsolationForestDetector(contamination=0.5)

        # Invalid
        with self.assertRaises(ValueError):
            IsolationForestDetector(contamination=0.0)

        with self.assertRaises(ValueError):
            IsolationForestDetector(contamination=0.6)

        with self.assertRaises(ValueError):
            IsolationForestDetector(contamination=-0.1)

        with self.assertRaises(ValueError):
            IsolationForestDetector(contamination="invalid_string")

    def test_empty_prediction_input(self):
        """Scoring an empty list of vectors should return an empty list without error."""
        detector = IsolationForestDetector(estimator=MockIsolationForestEstimator())
        detector.fit(self.normal_training_data)

        self.assertEqual(detector.predict([]), [])
        self.assertEqual(score_flow_vectors(detector, []), [])

    def test_unfitted_detector_raises_error(self):
        """Calling predict or score_vectors before fitting must raise ValueError."""
        detector = IsolationForestDetector(estimator=MockIsolationForestEstimator())
        with self.assertRaises(ValueError):
            detector.predict([self.normal_training_data[0]])

    def test_training_and_scoring_with_estimator(self):
        """Detector should return predictions, boolean flags, and continuous anomaly scores."""
        detector = IsolationForestDetector(
            contamination=0.05,
            random_state=42,
            estimator=MockIsolationForestEstimator(),
        )
        detector.fit(self.normal_training_data)

        test_data = [self.normal_training_data[0], self.anomaly_flow]
        results = detector.predict(test_data)

        self.assertEqual(len(results), 2)

        # Check structure of result dictionaries
        for res in results:
            self.assertIn("is_anomaly", res)
            self.assertIn("prediction", res)
            self.assertIn("anomaly_score", res)
            self.assertIn("decision_function", res)
            self.assertIsInstance(res["is_anomaly"], bool)
            self.assertIn(res["prediction"], ("anomaly", "normal"))
            self.assertIsInstance(res["anomaly_score"], float)
            self.assertIsInstance(res["decision_function"], float)

        # Anomaly flow should have significantly higher anomaly score than normal flow
        normal_res = results[0]
        anomaly_res = results[1]
        self.assertGreater(anomaly_res["anomaly_score"], normal_res["anomaly_score"])
        self.assertTrue(anomaly_res["is_anomaly"])
        self.assertEqual(anomaly_res["prediction"], "anomaly")

    def test_deterministic_behavior_estimator(self):
        """Testing deterministic behavior: identical inputs produce identical scores."""
        det_1 = IsolationForestDetector(estimator=MockIsolationForestEstimator(random_state=42))
        det_2 = IsolationForestDetector(estimator=MockIsolationForestEstimator(random_state=42))

        det_1.fit(self.normal_training_data)
        det_2.fit(self.normal_training_data)

        test_data = [self.normal_training_data[0], self.anomaly_flow]
        res_1 = det_1.predict(test_data)
        res_2 = det_2.predict(test_data)

        self.assertEqual(res_1[0]["anomaly_score"], res_2[0]["anomaly_score"])
        self.assertEqual(res_1[1]["anomaly_score"], res_2[1]["anomaly_score"])
        self.assertEqual(res_1[0]["is_anomaly"], res_2[0]["is_anomaly"])
        self.assertEqual(res_1[1]["is_anomaly"], res_2[1]["is_anomaly"])


    @unittest.skipUnless(SKLEARN_AVAILABLE, "scikit-learn is not installed in the environment")
    def test_sklearn_normal_training_and_scoring(self):
        """Integration test with scikit-learn IsolationForest if installed."""
        detector = train_isolation_forest(
            self.normal_training_data,
            contamination=0.1,
            random_state=DEFAULT_RANDOM_STATE,
        )

        results = detector.predict([self.normal_training_data[0], self.anomaly_flow])
        self.assertEqual(len(results), 2)
        self.assertIsInstance(results[0]["is_anomaly"], bool)
        self.assertIsInstance(results[1]["is_anomaly"], bool)

    @unittest.skipUnless(SKLEARN_AVAILABLE, "scikit-learn is not installed in the environment")
    def test_deterministic_behavior_sklearn(self):
        """With fixed random_state, training twice on the same data yields identical scores."""
        detector_1 = train_isolation_forest(self.normal_training_data, random_state=42)
        detector_2 = train_isolation_forest(self.normal_training_data, random_state=42)

        test_data = [self.normal_training_data[0], self.anomaly_flow]
        res_1 = detector_1.predict(test_data)
        res_2 = detector_2.predict(test_data)

        self.assertEqual(res_1[0]["anomaly_score"], res_2[0]["anomaly_score"])
        self.assertEqual(res_1[1]["anomaly_score"], res_2[1]["anomaly_score"])
        self.assertEqual(res_1[0]["is_anomaly"], res_2[0]["is_anomaly"])
        self.assertEqual(res_1[1]["is_anomaly"], res_2[1]["is_anomaly"])

    def test_missing_sklearn_raises_import_error(self):
        """When scikit-learn is not available and no estimator is passed, fit() raises ImportError."""
        if not SKLEARN_AVAILABLE:
            detector = IsolationForestDetector()
            with self.assertRaises(ImportError) as ctx:
                detector.fit(self.normal_training_data)
            self.assertIn("scikit-learn is required", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
