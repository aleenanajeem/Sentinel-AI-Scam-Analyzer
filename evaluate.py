
import json
import requests

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

# ==========================================
# LOAD TEST DATASET
# ==========================================

with open("test_dataset.json", "r", encoding="utf-8") as file:
    dataset = json.load(file)

# ==========================================
# CONNECT TO SENTINEL AI
# ==========================================

API_URL = "http://127.0.0.1:5000/analyze"

# ==========================================
# VERDICT CLASSIFICATION
# ==========================================

def normalize_verdict(analysis):

    analysis = analysis.lower()

    if "likely phishing" in analysis:
        return "Likely Phishing"

    if "no known threat found" in analysis:
        return "No Known Threat Found"

    if "suspicious" in analysis:
        return "Suspicious"

    if "inconclusive" in analysis:
        return "Inconclusive"

    return "Unknown"

# ==========================================
# RUN EVALUATION
# ==========================================

correct = 0
error_count = 0
total = len(dataset)

results = []

actual_labels = []
predicted_labels = []

for item in dataset:

    print(f"\nTesting message {item['id']}: {item['category']}")

    payload = {
        "message": item["message"],
        "message_type": item["message_type"]
    }

    try:

        response = requests.post(
            API_URL,
            json=payload,
            timeout=120
        )

        response.raise_for_status()

        data = response.json()

        predicted = normalize_verdict(data["ai_analysis"])
        expected = item["label"]

        actual_labels.append(expected)
        predicted_labels.append(predicted)

        if predicted == expected:
            correct += 1
            result = "PASS"
        else:
            result = "FAIL"

        results.append({
            "id": item["id"],
            "category": item["category"],
            "expected": expected,
            "predicted": predicted,
            "result": result
        })

        print("Expected:", expected)
        print("Predicted:", predicted)
        print("Result:", result)

    except Exception as error:

        error_count += 1

        results.append({
            "id": item["id"],
            "category": item["category"],
            "expected": item["label"],
            "predicted": "API Error",
            "result": "ERROR"
        })

        print("Test failed:", error)

# ==========================================
# FINAL SUMMARY
# ==========================================

print("\n==========================================")
print("SENTINEL AI EVALUATION SUMMARY")
print("==========================================")

print(f"Total Dataset Messages: {total}")
print(f"Successful API Responses: {len(actual_labels)}")
print(f"Correct Predictions: {correct}")
print(f"Incorrect Predictions: {len(actual_labels) - correct}")
print(f"API Errors: {error_count}")

if total > 0:

    overall_accuracy = (correct / total) * 100

    print(f"Overall Accuracy (including API errors): {overall_accuracy:.2f}%")

if actual_labels:

    evaluation_accuracy = accuracy_score(
        actual_labels,
        predicted_labels
    )

    print(f"Accuracy (successful responses only): {evaluation_accuracy * 100:.2f}%")

# ==========================================
# DETAILED RESULTS
# ==========================================

print("\nDetailed Results:")

for result in results:
    print(result)

# ==========================================
# BINARY PHISHING DETECTION METRICS
# ==========================================

print("\n==========================================")
print("PHISHING DETECTION PERFORMANCE METRICS")
print("==========================================")

if actual_labels:

    # Convert labels into binary classes:
    # 1 = Likely Phishing
    # 0 = Not labeled Likely Phishing

    actual_binary = [
        1 if label == "Likely Phishing" else 0
        for label in actual_labels
    ]

    predicted_binary = [
        1 if label == "Likely Phishing" else 0
        for label in predicted_labels
    ]

    print("Accuracy:", accuracy_score(
        actual_binary,
        predicted_binary
    ))

    print("Precision:", precision_score(
        actual_binary,
        predicted_binary,
        zero_division=0
    ))

    print("Recall:", recall_score(
        actual_binary,
        predicted_binary,
        zero_division=0
    ))

    print("F1 Score:", f1_score(
        actual_binary,
        predicted_binary,
        zero_division=0
    ))

    print("\nConfusion Matrix:")
    print("Rows = Actual, Columns = Predicted")
    print("Order = [Not Phishing, Likely Phishing]")

    print(confusion_matrix(
        actual_binary,
        predicted_binary,
        labels=[0, 1]
    ))

    print("\nClassification Report:")

    print(classification_report(
        actual_binary,
        predicted_binary,
        labels=[0, 1],
        target_names=[
            "Not Phishing",
            "Likely Phishing"
        ],
        zero_division=0
    ))

else:

    print("No successful API responses available for metrics.")

# ==========================================
# API RELIABILITY
# ==========================================

print("\n==========================================")
print("API RELIABILITY")
print("==========================================")

if total > 0:

    api_success_rate = (
        len(actual_labels) / total
    ) * 100

    print(f"Successful Requests: {len(actual_labels)}/{total}")
    print(f"Failed Requests: {error_count}/{total}")
    print(f"API Success Rate: {api_success_rate:.2f}%")

print("\nEvaluation completed.")
