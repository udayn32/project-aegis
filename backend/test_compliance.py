import json, urllib.request

url = "http://127.0.0.1:8000/api/search/analyze?limit=13&log_source_file=compliance"
data = json.loads(urllib.request.urlopen(url).read())

with open("compliance_results.txt", "w", encoding="utf-8") as f:
    f.write("COMPLIANCE DETECTION RESULTS\n")
    f.write("=" * 60 + "\n\n")
    
    for i, e in enumerate(data["events"], 1):
        level = e["threat_level"].upper()
        score = e["threat_score"]
        tags = e["mitre_tags"]
        indicators = e["threat_indicators"]
        
        f.write(f"Event {i}: {level} (score={score}/100)\n")
        for ind in indicators:
            f.write(f"  - {ind}\n")
        for tag in tags:
            f.write(f"  [TAG] {tag}\n")
        f.write("\n")

    f.write("=" * 60 + "\n")
    f.write(f"Summary: {json.dumps(data['summary'])}\n")
    f.write(f"Query time: {data['query_time_ms']}ms\n")

print("Results written to compliance_results.txt")
