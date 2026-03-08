import pandas as pd

def compute_metrics(results_list):
    """
    Computes standard classification metrics (TP, FP, TN, FN, Precision, Recall, F1)
    for each attack class in the results.
    """
    # Identify all unique ground truth classes
    classes = set(r['ground_truth'] for r in results_list if r['ground_truth'] != 'BENIGN')
    
    metrics = {}
    
    for attack_class in classes:
        TP = 0 # True Positives: Is Attack, Predicted Attack
        FP = 0 # False Positives: Is Benign, Predicted Attack
        TN = 0 # True Negatives: Is Benign, Predicted Benign
        FN = 0 # False Negatives: Is Attack, Predicted Benign
        
        for r in results_list:
            actual = r['ground_truth']
            predicted = r['predicted']
            
            if actual == attack_class:
                if predicted == attack_class:
                    TP += 1
                else:
                    FN += 1
            elif actual == 'BENIGN':
                if predicted != 'BENIGN':
                    FP += 1
                else:
                    TN += 1
                    
        # Calculate derived metrics safely
        precision = TP / (TP + FP) if (TP + FP) > 0 else 0
        recall = TP / (TP + FN) if (TP + FN) > 0 else 0
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
        accuracy = (TP + TN) / (TP + TN + FP + FN) if (TP + TN + FP + FN) > 0 else 0
        fpr = FP / (FP + TN) if (FP + TN) > 0 else 0
        
        metrics[attack_class] = {
            'TP': TP, 'FP': FP, 'TN': TN, 'FN': FN,
            'Accuracy': round(accuracy, 4),
            'Precision': round(precision, 4),
            'Recall': round(recall, 4),
            'F1': round(f1, 4),
            'FPR': round(fpr, 4)
        }
        
    return metrics


def print_table(metrics_dict):
    """
    Prints the metrics dictionary as a formatted console table.
    """
    print("\n" + "="*80)
    print(f"{'Attack Class':<15} | {'Precision':<10} | {'Recall':<10} | {'F1-Score':<10} | {'FPR':<10}")
    print("-" * 80)
    
    for attack_class, m in metrics_dict.items():
        print(f"{attack_class:<15} | {m['Precision']:<10.4f} | {m['Recall']:<10.4f} | {m['F1']:<10.4f} | {m['FPR']:<10.4f}")
        
    print("="*80 + "\n")


def save_csv(metrics_dict, output_path):
    """
    Saves the computed metrics dictionary to a CSV file.
    """
    # Convert dict of dicts to a flat dataframe
    df = pd.DataFrame.from_dict(metrics_dict, orient='index')
    df.index.name = 'Attack_Class'
    df.reset_index(inplace=True)
    df.to_csv(output_path, index=False)
    print(f"[*] Saved evaluation metrics to {output_path}")