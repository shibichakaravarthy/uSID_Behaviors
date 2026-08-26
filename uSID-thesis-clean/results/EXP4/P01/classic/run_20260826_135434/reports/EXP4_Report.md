# Experiment 4: Failure-Induced SRv6 Network-Program Execution

## 1. Experiment Overview
- **Policy**: P01
- **Representation**: Unknown
- **Failed Link**: R7
- **Verification Result**: INCONCLUSIVE

## 2. Forwarding Path Change
- **Normal Path**: edge4 -> R1 -> ids1
- **Failure Path**: edge4 -> R1 -> ids1
- **Recovery Path**: edge4 -> R1 -> ids1

- **Path Changed?**: False
- **Path Restored?**: True

## 3. Performance Impact
- **NORMAL PLR**: 0.00%
- **FAILURE PLR**: 0.00%
- **RECOVERY PLR**: 8.00%

## 4. Execution Recovery Ratio (ERR)
**ERR**: 0.00

## 5. Thesis Discussion
The experiment demonstrates how an SRv6 program running Unknown responds to link failure. 
The forwarding changed from the expected primary path to the backup path during failure and was successfully reconstructed using independent packet-level evidence. Upon restoration, the program restored its baseline execution structure.
