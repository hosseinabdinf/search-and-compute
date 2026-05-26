```mermaid
sequenceDiagram
    participant U as User / Data Owner
    participant TA as Trusted Authority (SEV)
    participant CSP as Cloud Service Provider
    participant DA as Deletion Authority (SEV)

    Note over U, DA: 1. Search Phase
    U->>TA: 1. Send Hash of Keyword: h(w)
    TA->>TA: 2. Look up No.Search[w], No.Files[w]
    TA->>TA: 3. Compute unique key K_w and Addresses
    TA->>CSP: 4. Send Search Token: τ_s = (K_w, No.Files[w], L_up)
    CSP->>CSP: 5. Lookup Encrypted Files in Dict
    
    Note over CSP, DA: 2. Backward Privacy (Filtering) Phase
    CSP->>DA: 6. Forward Results (R_w) and τ_s
    DA->>DA: 7. Decrypt Results, check against L_TBD (To Be Deleted)
    DA->>U: 8. Send Filtered, Valid Results
    DA->>CSP: 9. Send Re-encrypted update lists (L_del)
    CSP->>CSP: 10. Delete old Dict entries, insert new L_del entries
```