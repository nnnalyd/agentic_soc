
Analysing a RAT malware yay. We're gonna do some reverse engineering in this one. I'm gonna need some help from the write-up.

Getting asked about the MD5 hash of the malware sample. 
![](images/Pasted%20image%2020260813151740.png)

We're asked about the mutex. Mutex or Mutual Exclusion, thread limiting for processes.
![](images/Pasted%20image%2020260813152154.png)

Address of the function that creates a process snapshot. Some research says its : CreateToolHelp32Snapshot lets find that in the sample.
![](images/Pasted%20image%2020260813152600.png)

