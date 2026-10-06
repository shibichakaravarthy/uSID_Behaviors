import glob
import re

for filepath in glob.glob("deployment/**/*.sh", recursive=True):
    with open(filepath, "r") as f:
        content = f.read()

    if "End.X" in content:
        # Uncomment commented ip -6 route lines with End.X
        content = re.sub(r"#\s*(ip -6 route (?:add|del) .*?End\.X.*)", r"\1", content)
        # Replace the placeholder <R6-address-on-R7-eth4> with a dummy ipv6 address
        content = content.replace("<R6-address-on-R7-eth4>", "fc00:1000:0607::1")
        # Ensure it works for other placeholders if any
        content = re.sub(r"<[^>]+>", "fc00:1000:0000::1", content)

        with open(filepath, "w") as f:
            f.write(content)
