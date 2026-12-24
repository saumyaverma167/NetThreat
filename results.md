# CICIDS2017 results (20% sample, duplicates removed)

## Random 70/30 split
Train rows: 328132, test rows: 140628

### Random Forest (supervised)
```
              precision    recall  f1-score   support

      benign      0.999     0.998     0.999    120062
      attack      0.991     0.995     0.993     20566

    accuracy                          0.998    140628
   macro avg      0.995     0.997     0.996    140628
weighted avg      0.998     0.998     0.998    140628
```
```
                              detected  test_rows
Label                                            
Bot                              0.761        117
DDoS                             0.999       7774
DoS GoldenEye                    0.995        613
DoS Hulk                         0.998      10456
DoS Slowhttptest                 0.981        310
DoS slowloris                    0.994        345
FTP-Patator                      0.998        411
Infiltration                     0.000          3
PortScan                         0.967        180
SSH-Patator                      0.954        218
Web Attack - Brute Force       0.895        105
Web Attack - Sql Injection     1.000          1
Web Attack - XSS               0.970         33
```

### Isolation Forest (benign-only training)
```
              precision    recall  f1-score   support

      benign      0.918     0.950     0.933    120062
      attack      0.632     0.502     0.559     20566

    accuracy                          0.884    140628
   macro avg      0.775     0.726     0.746    140628
weighted avg      0.876     0.884     0.879    140628
```
```
                              detected  test_rows
Label                                            
Bot                              0.034        117
DDoS                             0.170       7774
DoS GoldenEye                    0.132        613
DoS Hulk                         0.813      10456
DoS Slowhttptest                 0.726        310
DoS slowloris                    0.510        345
FTP-Patator                      0.000        411
Infiltration                     1.000          3
PortScan                         0.011        180
SSH-Patator                      0.000        218
Web Attack - Brute Force       0.029        105
Web Attack - Sql Injection     0.000          1
Web Attack - XSS               0.030         33
```

## Unseen day: train Monday-Thursday, test Friday
Train rows: 363456, test rows: 105304

### Random Forest (supervised)
```
              precision    recall  f1-score   support

      benign      0.779     0.999     0.876     78584
      attack      0.984     0.168     0.287     26720

    accuracy                          0.788    105304
   macro avg      0.882     0.584     0.581    105304
weighted avg      0.831     0.788     0.726    105304
```
```
          detected  test_rows
Label                        
Bot          0.000        353
DDoS         0.174      25723
PortScan     0.030        644
```

### Isolation Forest (benign-only training)
```
              precision    recall  f1-score   support

      benign      0.767     0.931     0.841     78584
      attack      0.452     0.168     0.245     26720

    accuracy                          0.737    105304
   macro avg      0.610     0.549     0.543    105304
weighted avg      0.687     0.737     0.690    105304
```
```
          detected  test_rows
Label                        
Bot          0.028        353
DDoS         0.174      25723
PortScan     0.009        644
```