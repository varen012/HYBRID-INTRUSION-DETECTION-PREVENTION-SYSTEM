from fpdf import FPDF
import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd
import os

def generate_report(metrics_dict, dataset_stats, output_path):
    """
    Generates a multi-page PDF evaluation report using fpdf2, matplotlib, and seaborn.
    
    Args:
        metrics_dict: The output from metrics.compute_metrics()
        dataset_stats: dict containing info like total flows and distribution
        output_path: Path to save the resulting .pdf file
    """
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    
    # === Page 1: Abstract & Dataset Summary ===
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 20)
    pdf.cell(0, 15, "NetShield IDS - Performance Evaluation Report", align="C", ln=True)
    
    pdf.set_font("Helvetica", "", 12)
    pdf.multi_cell(0, 10, "This automated report contains the evaluation results of the NetShield Intrusion Detection System against the CIC-IDS-2017 network traffic dataset. It outlines the precision, recall, and detection rates across multiple attack vectors including DoS, Web Attacks, and Botnets.", ln=True)
    
    pdf.ln(10)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "Dataset Summary", ln=True)
    pdf.set_font("Helvetica", "", 12)
    pdf.cell(0, 10, f"Total Flows Processed: {dataset_stats.get('total_flows', 0)}", ln=True)
    
    # Dataset Distribution Table
    pdf.ln(5)
    pdf.set_font("Helvetica", "B", 10)
    # Header
    pdf.cell(90, 8, "Class Label", border=1)
    pdf.cell(50, 8, "Flow Count", border=1, ln=True)
    
    pdf.set_font("Helvetica", "", 10)
    for label, count in dataset_stats.get('distribution', {}).items():
        pdf.cell(90, 8, str(label), border=1)
        pdf.cell(50, 8, str(count), border=1, ln=True)


    # === Page 2: Metrics Table ===
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Per-Class Performance Metrics", ln=True)
    pdf.ln(5)
    
    pdf.set_font("Helvetica", "B", 10)
    cols = ['Attack Class', 'Precision', 'Recall', 'F1-Score', 'FPR']
    col_widths = [50, 35, 35, 35, 35]
    
    for i, col in enumerate(cols):
        pdf.cell(col_widths[i], 10, col, border=1, align='C')
    pdf.ln()
    
    pdf.set_font("Helvetica", "", 10)
    for attack_class, m in metrics_dict.items():
        pdf.cell(col_widths[0], 10, attack_class, border=1)
        pdf.cell(col_widths[1], 10, f"{m['Precision']:.4f}", border=1, align='C')
        pdf.cell(col_widths[2], 10, f"{m['Recall']:.4f}", border=1, align='C')
        pdf.cell(col_widths[3], 10, f"{m['F1']:.4f}", border=1, align='C')
        pdf.cell(col_widths[4], 10, f"{m['FPR']:.4f}", border=1, align='C', ln=True)


    # === Page 3: Detection Rate Bar Chart ===
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Detection Rates by Attack Class", ln=True)
    
    # Generate Chart
    classes = list(metrics_dict.keys())
    # Recall represents the True Positive Rate (Detection Rate)
    drates = [metrics_dict[c]['Recall'] for c in classes]
    
    plt.figure(figsize=(8, 5))
    sns.barplot(x=classes, y=drates, palette="viridis")
    plt.title('True Positive Rate (Detection Rate)')
    plt.ylabel('Recall')
    plt.ylim(0, 1.1)
    
    chart_path = "temp_bar_chart.png"
    plt.savefig(chart_path, bbox_inches='tight')
    plt.close()
    
    pdf.image(chart_path, x=15, w=180)
    os.remove(chart_path) # Clean up temp image


    # === Page 4: Confusion Matrix Heatmap ===
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Summary Confusion Data", ln=True)
    
    # We'll plot a simplified heatmap of TP vs FN for each class
    # (A true full multiclass confusion matrix requires processing the raw predictions array)
    heatmap_data = []
    
    for c in classes:
        heatmap_data.append({
            'Attack Class': c,
            'Detected (TP)': metrics_dict[c]['TP'],
            'Missed (FN)': metrics_dict[c]['FN'],
            'False Alarms (FP)': metrics_dict[c]['FP'] # Technically against BENIGN traffic, categorized here for visualization
        })
        
    df_hm = pd.DataFrame(heatmap_data).set_index('Attack Class')
    
    plt.figure(figsize=(8, 6))
    sns.heatmap(df_hm, annot=True, fmt='d', cmap='Reds')
    plt.title('Absolute Match Counts per Class')
    
    hm_path = "temp_heatmap.png"
    plt.savefig(hm_path, bbox_inches='tight')
    plt.close()
    
    pdf.image(hm_path, x=15, w=180)
    os.remove(hm_path)

    # Save final PDF
    pdf.output(output_path)
    print(f"[*] Saved evaluation PDF report to {output_path}")