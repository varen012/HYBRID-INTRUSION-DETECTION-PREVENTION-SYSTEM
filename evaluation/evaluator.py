class Evaluator:
    """
    Runs the dataset through the detection modules and collects performance results.
    """
    def __init__(self, dos_detector, malware_fingerprinter, signature_engine, config):
        self.dos_detector = dos_detector
        self.malware_fingerprinter = malware_fingerprinter
        self.signature_engine = signature_engine
        self.config = config

    def evaluate(self, flow_iterator):
        """
        Processes an iterator of flow dictionaries and evaluates them against 
        the appropriate detection modules.
        
        Args:
            flow_iterator: Generator yielding flow dictionaries from flow_replayer.
        Returns:
            list: A list of result dictionaries.
        """
        results = []
        count = 0
        
        # We need to map the predicted class
        for flow in flow_iterator:
            ground_truth = flow.get('label', 'UNKNOWN')
            predicted = 'BENIGN'
            alert = None
            
            # Run detectors based on the nature of the attack to isolate testing
            # Or run all of them for BENIGN to test for False Positives
            
            if ground_truth in ['DoS', 'DDoS']:
                 alert = self.dos_detector.analyze(flow)
                 if alert: predicted = ground_truth
                 
            elif ground_truth in ['Bot', 'Web Attack']:
                 alert = self.malware_fingerprinter.analyze(flow)
                 if alert: predicted = ground_truth
                 
            elif ground_truth == 'PortScan':
                 # Using the signature engine for port scans
                 matches = self.signature_engine.match(flow)
                 if matches: 
                     alert = matches[0]
                     predicted = 'PortScan'
                     
            elif ground_truth == 'BENIGN':
                 # Ground truth says it's clean traffic.
                 # Run it through everything. If ANYTHING triggers, it's a False Positive.
                 alert = self.dos_detector.analyze(flow) or \
                         self.malware_fingerprinter.analyze(flow)
                         
                 # Check signatures too
                 if not alert:
                     matches = self.signature_engine.match(flow)
                     if matches: alert = matches[0]
                     
                 if alert:
                     # It fired on benign traffic. Mark the prediction as whatever fired it.
                     # For evaluation purposes, any firing is an FP.
                     predicted = 'ATTACK_FP'
            
            # Store the evaluation result
            results.append({
                'flow': flow,
                'ground_truth': ground_truth,
                'predicted': predicted,
                'alert': alert
            })
            
            count += 1
            if count % 1000 == 0:
                print(f"[*] Processed {count} flows for evaluation...")
                
        return results