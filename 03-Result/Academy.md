Question 1:
Obtained by an nmap scan on target machine. Answer wanted 3 open tcp ports, yet 2 tcp ports were obtained, ssh port and an apache port. Why??
![](images/Pasted%20image%2020260730183428.png)

Question 2: 
Scripting language obtained after investigating the web server found through port scan. Added target ip and web address to /etc/hosts. Then found php suffix
![](images/Pasted%20image%2020260730183355.png)

hint spoke of a dirsearch, i hate python package installations sometimes. I hate using venv because i always forget how to use it:
*python3 -m venv .venv
source .venv/bin/activate*

The dirsearch program found some interesting things. Notably, admin.php. and of course navigating to it, and putting our credentials yielded... nothing. How about we intercept it to see whats going on.

Upon intercepting a admin login with our credentials revealed.... nothing.

Our intercepted http request revealed a nice line on the register of a new account
![](images/Pasted%20image%2020260730184702.png)
kaboom. let's make this a 1.
![](images/Pasted%20image%2020260730185755.png)