import uuid
import time
from typing import Dict, List, Callable

class AlertManager:
    """
    Alert Management Engine.
    Handles validation, enrichment, storage, and dispatching of alerts.
    """
    def __init__(self, storage, config):
        """
        Initializes the AlertManager.
        Args:
            storage: An instance of AlertStorage for saving to the database.
            config: General configuration dictionary.
        """
        self.storage = storage
        self.config = config
        
        # Valid severity levels
        self.valid_severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
        
        # List of callback functions (listeners) for new alerts.
        # e.g., the Dashboard WebSocket server will register a callback here
        # to push alerts to the frontend in real-time.
        self.callbacks = []

    def register_callback(self, fn: Callable[[Dict], None]):
        """
        Registers a listener function to be called when a new alert is processed.
        """
        if fn not in self.callbacks:
            self.callbacks.append(fn)

    def process(self, alert_dict: dict) -> dict:
        """
        Validates, enriches, stores, and dispatches an incoming alert.
        Args:
            alert_dict (dict): The raw alert dictionary from detection modules.
        Returns:
            dict: The enriched and stored alert.
        """
        if not alert_dict:
            return None

        # 1. Enrichment: Generate a unique ID
        alert_dict['alert_id'] = str(uuid.uuid4())
        
        # 2. Enrichment/Validation: Ensure Timestamp exists
        if 'timestamp' not in alert_dict:
            alert_dict['timestamp'] = time.time()
            
        # 3. Enrichment/Validation: Normalize Severity
        severity = str(alert_dict.get('severity', 'LOW')).upper()
        if severity not in self.valid_severities:
            # Default to LOW if empty or invalid
            severity = 'LOW' 
        alert_dict['severity'] = severity
        
        # 4. Storage: Save the enriched alert to the database
        if self.storage:
            self.storage.save(alert_dict)
            
        # 5. Dispatch: Notify all registered listeners
        self.dispatch(alert_dict)
        
        return alert_dict

    def dispatch(self, alert_dict: dict):
        """
        Sends the alert to all registered callbacks.
        """
        for callback in self.callbacks:
            try:
                # Call listener with the alert
                callback(alert_dict)
            except Exception as e:
                # Log error but prevent one broken listener from stopping the others
                print(f"Error dispatching alert to callback: {e}")

    def get_recent(self, n=50) -> List[Dict]:
        """
        Retrieves the N most recent alerts from storage.
        If storage is not available, returns an empty list.
        """
        if self.storage:
            return self.storage.get_recent(n)
        return []