
Initial Access: acquired by nmap scan onto target IP. Found ssh port open, another discovery scan of the top 100 ports found a misconfigured snmp port, leaving password in system description.

SSH access to consultant user was made. Images were found of a  network diagram, assumption is for the target network. Network scan made to verify network structure.
![](images/Pasted%20image%2020260811145452.png)

Discovery showed a PSK network, so we attack it, with the aim to capture a handshake.

Post intercepting handshake, we got a nice capture of the handshake, we cracked it.

![](images/Pasted%20image%2020260811150908.png)

After looking at our packets, we discovered a nice cookie hiding within http packets
![](images/Pasted%20image%2020260811151135.png)

RxBlZhLmOkacNWScmZ6D, PHPSESSID=9ei236faplvteb3i4588alqkld; UserRole=user


Leveraging a lot of PSK here for some scanning and network connections.
![](images/Pasted%20image%2020260811152242.png)

Got an internal IP and did a scan, SSH also open on this one, domain and http services
![](images/Pasted%20image%2020260811152350.png)

We will be doing an ssh into the http port, and giving us a port on our local machine that points to it. Yay we got a local site
![](images/Pasted%20image%2020260811152558.png)

Injected our cookie.
![](images/Pasted%20image%2020260811153942.png)

So we found our user flag. After injecting a malicious phtml file into a file upload on the site. Before that we managed to get access to the webserver command shell, where we found a login.php file that contained some insecure progamming, a password in plain sight.
![](images/Pasted%20image%2020260811154250.png)
![](images/Pasted%20image%2020260811154115.png)
JunDRDZKHDnpkpDDvay

In a send_certs bash file we found a remote password:

xGgWEwqUpfoOVsLeROeG

Nothing worked past this for a lateral movement phase