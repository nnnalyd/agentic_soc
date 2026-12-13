While setting up suricata and wazuh pipelines, I fired the malicious payload in hopes to receive an alert on wazuh security events. No alert was made when the exploit fired and gained root access to the docker container on the webapp. 

Upon investigation of suricata's logs, it does appear and it is captured, but it does not recognise the method as an alert but just a standard http request.