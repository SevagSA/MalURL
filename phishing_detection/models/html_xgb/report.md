# HTML/JS phishing model report (2026-12-12T14:39:40+00:00)

Dataset rows: 1300  labels: {'0': 780, '1': 520}  
Splits (domain-grouped): {'train': 832, 'val': 208, 'test': 260}  
Features used: 204 (excluded: 11)

## Test set

ROC-AUC **0.975** · PR-AUC **0.967** · Brier 0.050

| Operating point | Threshold | Accuracy | Precision | Recall | F1 | FPR | TN/FP/FN/TP |
|---|---|---|---|---|---|---|---|
| 0.5 | 0.500 | 0.935 | 0.907 | 0.933 | 0.919 | 0.064 | 146/10/7/97 |
| BLOCK | 0.722 | 0.931 | 0.930 | 0.894 | 0.912 | 0.045 | 149/7/11/93 |
| ALLOW/flag | 0.094 | 0.896 | 0.803 | 0.981 | 0.883 | 0.160 | 131/25/2/102 |

Decision thresholds chosen on validation: ALLOW < 0.094 ≤ SUSPICIOUS < 0.722 ≤ BLOCK

| Class | ALLOW | SUSPICIOUS | BLOCK |
|---|---|---|---|
| benign (n=156) | 84.0% | 11.5% | 4.5% |
| phishing (n=104) | 1.9% | 8.7% | 89.4% |

## Calibration (test, quantile bins)

| mean predicted | observed phishing rate |
|---|---|
| 0.004 | 0.000 |
| 0.007 | 0.000 |
| 0.010 | 0.038 |
| 0.017 | 0.038 |
| 0.039 | 0.000 |
| 0.271 | 0.231 |
| 0.780 | 0.846 |
| 0.949 | 0.846 |
| 0.981 | 1.000 |
| 0.993 | 1.000 |

## Top features (mean |SHAP| on test)

| feature | mean abs SHAP | gain share |
|---|---|---|
| html_n_links | 0.8762 | 0.125 |
| url_host_length | 0.8201 | 0.110 |
| res_n_urls | 0.8063 | 0.337 |
| url_path_length | 0.3663 | 0.035 |
| url_n_subdomains | 0.3417 | 0.008 |
| res_top_external_domain_share | 0.2589 | 0.005 |
| html_ratio_null_links | 0.1988 | 0.012 |
| js_n_external_scripts | 0.1976 | 0.019 |
| url_host_entropy | 0.1892 | 0.034 |
| html_n_scripts | 0.1890 | 0.015 |
| url_n_dots | 0.1694 | 0.016 |
| hdr_n_set_cookie | 0.1553 | 0.006 |
| js_max_script_entropy | 0.1148 | 0.015 |
| url_n_host_hyphens | 0.1046 | 0.007 |
| url_length | 0.0812 | 0.018 |
| hdr_n_security_headers | 0.0772 | 0.010 |
| js_entropy | 0.0668 | 0.007 |
| js_n_external_unknown_domain | 0.0636 | 0.002 |
| url_entropy | 0.0635 | 0.014 |
| res_ratio_external_non_link | 0.0631 | 0.015 |
| html_n_buttons | 0.0587 | 0.011 |
| html_login_keywords_text | 0.0586 | 0.009 |
| html_has_copyright | 0.0570 | 0.004 |
| js_longest_line | 0.0566 | 0.006 |
| hdr_csp_length | 0.0562 | 0.018 |
