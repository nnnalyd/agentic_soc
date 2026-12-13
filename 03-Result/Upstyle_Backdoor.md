
Okay so we're analysing a python backdoor method named UPSTYLE.

Our first question asks us to find a function that monitors a logfile for commands and executes them.
![](images/Pasted%20image%2020260813145731.png)
> above function, last While loop searches for a shell pattern in a given log file, it continues on and executes the command with the shell_pattern regex.

![](images/Pasted%20image%2020260813145941.png)
This write flag check seems to get last mod and access times and then writes lines (the command execution for loop seems to flag this writeflag) back into the file, probably just covering tracks there.

Other questions just ask me to find paths. 

Quite easy not crazy.