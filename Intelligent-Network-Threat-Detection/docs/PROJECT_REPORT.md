# Project Report: Intelligent Network Threat Detection System

## Abstract
This project demonstrates a defensive network-flow analysis pipeline. Authorised CSV flow records are cleaned, transformed into numeric features, classified by a supervised model, checked for statistical anomalies, and assigned a risk category for analyst review.

## Objectives
- Analyse supplied network-flow records.
- Prepare numeric features for machine-learning models.
- Classify traffic using a supervised classifier.
- Flag unusual feature patterns using anomaly detection.
- Present prioritised events in a dashboard and exportable reports.

## Architecture
Authorised flow CSV → preprocessing → feature selection → Random Forest classifier + Isolation Forest → risk assessment → SQLite event store → dashboard and CSV reports.

## Algorithms
Random Forest is used for multi-class supervised classification. Isolation Forest is used for unsupervised outlier detection. Their outputs are shown separately because an anomaly is not automatically proof of malicious activity.

## Evaluation
The training page reports held-out accuracy, weighted precision, weighted recall, weighted F1 and a confusion matrix. These values depend on the dataset, class distribution and label quality. Do not claim a particular accuracy without recording an actual run.

## Limitations
The prototype does not perform packet capture, deep packet inspection, automated blocking, or guaranteed identification of unauthorised access. The monitoring demo uses synthetic examples. Actual monitoring requires an authorised network-flow source and validation in the target environment.

## Future work
Add a supported flow collector, PostgreSQL persistence, model versioning, drift monitoring, threshold tuning, alert acknowledgement, audit history, and integration testing with a controlled authorised lab.
