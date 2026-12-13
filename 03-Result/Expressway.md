Exploiting IKE service.

Enumeration nmap tactics go by a good port scan

ports=$(nmap --open 10.129.238.52| grep open| cut -d ' ' -f 1|cut -d '/' -f
1|paste -sd,); nmap 10.129.238.52 -p $ports -sV -sC -Pn --disable-arp-ping

![](images/Pasted%20image%2020260813160527.png)
Only one tcp port open.

No credentials to really access a ssh connection, we're inclined to a udp port scan. We find a tftp port open, which is a file transfer tool that requires no usernames/passwords

We did another udp port scan:
![](images/Pasted%20image%2020260813161057.png)

We're moving to using IKE related discovery tools