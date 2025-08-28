import json
import re
import csv
import sys

class PIIScanner:
    def __init__(self):
        # Compile regex patterns once
        self.phone_pat = re.compile(r'^(\d{10})$')
        self.aadhar_pat = re.compile(r'^(\d{12})$')
        self.passport_pat = re.compile(r'^([A-Z]\d{7})$')
        self.upi_pat = re.compile(r'^(.+@.+\..+|\d{10}@\w+)$')
        self.email_pat = re.compile(r'^[^@]+@[^@]+\.[^@]+$')
        self.ip_pat = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
        
        # Combinatorial PII indicators
        self.combo_keys = {'name', 'email', 'address', 'device_id', 'ip_address'}
        
        # Non-PII fields (never consider as PII)
        self.safe_fields = {
            'customer_id', 'order_value', 'product', 'category', 'transaction_type',
            'product_id', 'pin_code', 'product_category', 'amount', 'order_id',
            'booking_reference', 'app_version', 'transaction_id', 'status', 'order_date',
            'state', 'product_name', 'age', 'verification_status', 'query_type', 'merchant',
            'product_description', 'price', 'sms_consent', 'username', 'last_login',
            'kyc_status', 'region', 'warehouse_code', 'contact', 'carrier', 'subscription_type',
            'renewal_date', 'brand', 'model', 'size', 'currency', 'exchange_rate',
            'notification_preference', 'product_rating', 'review_count', 'family_size',
            'delivery_zone', 'app_name', 'version', 'issue_date', 'profession', 'address_proof',
            'ticket_id', 'search_query', 'filters', 'auto_debit', 'state_code', 'gst_number',
            'feature_flag', 'enabled', 'discount_code', 'validity', 'nationality', 'wishlist_count',
            'biometric_status', 'payment_gateway', 'transaction_fee', 'first_name', 'last_name',
            'city', 'last_name_initial', 'age_group', 'gender', 'customer_segment', 'loyalty_points',
            'order_type', 'shipping_method', 'author', 'device_type', 'session_id', 'duration',
            'payment_method', 'warehouse_code', 'inventory_level', 'reorder_point', 'discount_percentage',
            'usage_limit', 'requests_per_minute', 'quota_exceeded', 'processed_records', 'error_count',
            'timestamp', 'module', 'value', 'unit', 'rollout_percentage', 'health_status', 'connection_pool',
            'active_connections', 'message_count', 'consumers', 'ttl', 'hit_ratio', 'environment',
            'rollback_available', 'severity', 'acknowledged', 'size', 'verification', 'passed', 'failed',
            'commit_hash', 'deployment_time', 'availability_zone', 'instance_type', 'high_risk', 'medium_risk',
            'target_groups', 'healthy_targets', 'cache_hit_ratio', 'origin_requests', 'issuer', 'widgets',
            'refresh_interval', 'last_audit', 'training_data', 'source', 'destination', 'cpu_usage', 'memory_usage',
            'layers', 'commits_ahead', 'merge_conflicts', 'bytes_in', 'bytes_out', 'total_space', 'free_space',
            'cpu_time', 'active_threads', 'queue_size', 'pause_time', 'frequency', 'max_connections',
            'current_connections', 'document_count', 'exchange_type', 'routing_key', 'partition_count',
            'replication_factor', 'namespace', 'pod_count', 'service_count', 'communication', 'rate_limiting',
            'authentication', 'sidecar_proxy', 'mTLS_enabled', 'log_retention', 'alert_rules'
        }
    
    def is_standalone_pii(self, key, value):
        """Check if a field contains standalone PII"""
        if not value or key in self.safe_fields:
            return False
            
        val_str = str(value).strip()
        if not val_str:
            return False
            
        if key == 'phone':
            return bool(self.phone_pat.match(val_str))
        elif key == 'aadhar':
            return bool(self.aadhar_pat.match(val_str))
        elif key == 'passport':
            return bool(self.passport_pat.match(val_str))
        elif key == 'upi_id':
            return bool(self.upi_pat.match(val_str))
            
        return False
    
    def has_combinatorial_pii(self, record):
        """Check if record contains combinatorial PII"""
        count = 0
        for key in self.combo_keys:
            if key in record and record[key] and str(record[key]).strip():
                count += 1
                if count >= 2:
                    return True
        return False
    
    def mask_value(self, key, value):
        """Mask PII values appropriately"""
        if not value:
            return value
            
        val_str = str(value).strip()
        if not val_str:
            return value
            
        if key == 'phone':
            return val_str[:2] + 'X' * 6 + val_str[-2:]
        elif key == 'aadhar':
            return 'XXXX-XXXX-' + val_str[-4:]
        elif key == 'passport':
            if len(val_str) >= 8:
                return val_str[0] + 'X' * 6 + val_str[-1]
            return '[REDACTED]'
        elif key == 'upi_id':
            if '@' in val_str:
                user, domain = val_str.split('@', 1)
                if len(user) > 4:
                    return user[:2] + 'X' * (len(user)-4) + user[-2:] + '@' + domain
                return 'X' * len(user) + '@' + domain
            else:
                if len(val_str) > 8:
                    return val_str[:4] + 'X' * (len(val_str)-8) + val_str[-4:]
                return 'X' * len(val_str)
        elif key == 'name':
            if ' ' in val_str:
                parts = val_str.split()
                return ' '.join([p[0] + 'X' * (len(p)-1) for p in parts])
            return val_str[0] + 'X' * (len(val_str)-1)
        elif key == 'email':
            if '@' in val_str:
                user, domain = val_str.split('@', 1)
                return user[0] + 'X' * (len(user)-1) + '@' + domain
            return '[REDACTED]'
        elif key in ['address', 'device_id', 'ip_address']:
            return '[REDACTED]'
        
        return value

def process_data(input_file, output_file):
    """Main processing function"""
    scanner = PIIScanner()
    
    with open(input_file, 'r', encoding='utf-8') as infile, \
         open(output_file, 'w', newline='', encoding='utf-8') as outfile:
        
        reader = csv.DictReader(infile)
        writer = csv.DictWriter(outfile, ['record_id', 'redacted_data_json', 'is_pii'])
        writer.writeheader()
        
        for row in reader:
            try:
                record_id = row['record_id']
                # Clean and parse JSON
                json_str = row['data_json'].replace("'", '"')
                data = json.loads(json_str)
                
                has_pii = False
                redacted = {}
                combo_pii = scanner.has_combinatorial_pii(data)
                
                for key, value in data.items():
                    if scanner.is_standalone_pii(key, value):
                        has_pii = True
                        redacted[key] = scanner.mask_value(key, value)
                    elif combo_pii and key in scanner.combo_keys:
                        has_pii = True
                        redacted[key] = scanner.mask_value(key, value)
                    else:
                        redacted[key] = value
                
                writer.writerow({
                    'record_id': record_id,
                    'redacted_data_json': json.dumps(redacted),
                    'is_pii': has_pii
                })
                
            except Exception as e:
                # Fallback: write original data with no PII detected
                writer.writerow({
                    'record_id': row['record_id'],
                    'redacted_data_json': row['data_json'],
                    'is_pii': False
                })

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python detector.py input_file.csv")
        sys.exit(1)
    
    input_csv = sys.argv[1]
    output_csv = "redacted_output.csv"
    
    process_data(input_csv, output_csv)
    print(f"Processed {input_csv}. Results saved to {output_csv}")