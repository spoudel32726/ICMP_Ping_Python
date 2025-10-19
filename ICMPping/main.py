from socket import *
import os
import sys
import struct
import time
import select

ICMP_ECHO_REQUEST = 8  # ICMP type code for echo request

def checksum(source_bytes):
    """Compute the Internet Checksum of the supplied bytes."""
    csum = 0
    countTo = (len(source_bytes) // 2) * 2
    count = 0

    while count < countTo:
        thisVal = source_bytes[count + 1] * 256 + source_bytes[count]
        csum += thisVal
        csum &= 0xffffffff
        count += 2

    if countTo < len(source_bytes):
        csum += source_bytes[len(source_bytes) - 1]
        csum &= 0xffffffff

    csum = (csum >> 16) + (csum & 0xffff)
    csum += (csum >> 16)
    answer = ~csum & 0xffff
    answer = answer >> 8 | (answer << 8 & 0xff00)
    return answer

def sendOnePing(mySocket, destAddr, ID):
    """Send one ICMP Echo Request."""
    myChecksum = 0
    header = struct.pack("bbHHh", ICMP_ECHO_REQUEST, 0, myChecksum, ID, 1)
    data = struct.pack("d", time.time())

    # Calculate the checksum on the data and the dummy header.
    myChecksum = checksum(header + data)

    if sys.platform == 'darwin':
        myChecksum = htons(myChecksum) & 0xffff
    else:
        myChecksum = htons(myChecksum)

    header = struct.pack("bbHHh", ICMP_ECHO_REQUEST, 0, myChecksum, ID, 1)
    packet = header + data
    mySocket.sendto(packet, (destAddr, 1))

def receiveOnePing(mySocket, ID, timeout, destAddr):
    """Receive the ping from the socket."""
    timeLeft = timeout

    while True:
        startedSelect = time.time()
        whatReady = select.select([mySocket], [], [], timeLeft)
        howLongInSelect = time.time() - startedSelect

        if whatReady[0] == []:  # Timeout
            return "Request timed out."

        timeReceived = time.time()
        recPacket, addr = mySocket.recvfrom(1024)

        # Fetch the ICMP header from the IP packet
        ipHeader = recPacket[:20]
        icmpHeader = recPacket[20:28]
        icmpType, code, checksum, packetID, sequence = struct.unpack('bbHHh', icmpHeader)
        ttl = ipHeader[8]  # TTL byte (no need for ord() with bytes)

        # Verify this is our echo reply
        if icmpType != 0 or packetID != ID:
            continue

        # Compute round-trip time
        bytes_in_double = struct.calcsize("d")
        timeSent = struct.unpack("d", recPacket[28:28 + bytes_in_double])[0]
        rtt = (timeReceived - timeSent) * 1000
        return f"Reply from {destAddr}: bytes={len(recPacket)} time={rtt:.2f}ms TTL={ttl}"

        timeLeft -= howLongInSelect
        if timeLeft <= 0:
            return "Request timed out."

def doOnePing(destAddr, timeout):
    """Send and receive one ping."""
    icmp = getprotobyname("icmp")
    mySocket = socket(AF_INET, SOCK_RAW, icmp)

    myID = os.getpid() & 0xFFFF
    sendOnePing(mySocket, destAddr, myID)
    delay = receiveOnePing(mySocket, myID, timeout, destAddr)
    mySocket.close()
    return delay

def ping(host, timeout=1):
    """Ping a host."""
    dest = gethostbyname(host)
    print(f"Pinging {dest} using Python:\n")

    for i in range(4):  # send 4 pings
        delay = doOnePing(dest, timeout)
        print(delay)
        time.sleep(1)

if __name__ == '__main__':
    ping("8.8.8.8")  # Test with a responsive host like Google's DNS