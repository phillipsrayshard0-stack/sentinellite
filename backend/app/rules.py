import yaml

def load_rules(path="rules.yaml"):
    """Read detection rules from a YAML file into a Python dictionary."""
    with open(path) as f:
        return yaml.safe_load(f)
    
    
    
if __name__ == "__main__":
    rules = load_rules()
    print(f"Loaded {len(rules)} rules:\n")
    for name, settings in rules.items():
        status = "ON" if settings["enabled"] else "OFF"
        print(f"[{status}] {name} (severity: {settings.get('severity', 'varies')}, MITRE {settings['mitre']})")
    print("\nSensitive files:", rules["privilege_escalation"]["sensitive_files"])