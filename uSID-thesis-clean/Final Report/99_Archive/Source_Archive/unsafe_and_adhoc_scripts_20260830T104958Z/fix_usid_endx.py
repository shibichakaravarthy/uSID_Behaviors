import glob
import re

for filepath in glob.glob("deployment/usid/**/*.sh", recursive=True):
    with open(filepath, "r") as f:
        content = f.read()

    lines = content.splitlines()
    new_lines = []
    changed = False
    for line in lines:
        if "action End.X" in line and "flavors next-csid" not in line:
            # Insert flavors next-csid before dev
            line = line.replace(" dev ", " flavors next-csid dev ")
            changed = True
        new_lines.append(line)
        
    if changed:
        with open(filepath, "w") as f:
            f.write("\n".join(new_lines) + "\n")
