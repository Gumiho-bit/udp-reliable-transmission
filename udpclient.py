import socket
import struct
import time
import random
import threading
from datetime import datetime
import pandas as pd
import numpy as np

# 协议常量
TYPE_SYN = 0x01
TYPE_SYN_ACK = 0x02
TYPE_DATA = 0x03
TYPE_ACK = 0x04
TYPE_FIN = 0x05

# 学号后4位
STUDENT_ID_LAST4 = 2311
STUDENT_ID_XOR = STUDENT_ID_LAST4 ^ 0x5A3C  # 2311 ^ 23100 = 21307

# 配置参数
WINDOW_SIZE = 400
MAX_PACKET_SIZE = 80
MIN_PACKET_SIZE = 40
TOTAL_PACKETS = 30
TIMEOUT_BASE = 0.3


class UDPClient:
    def __init__(self, server_ip, server_port):
        self.server_addr = (server_ip, server_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(TIMEOUT_BASE)

        # 状态变量
        self.base = 0
        self.next_seq = 0
        self.packets = {}
        self.acked = set()
        self.rtts = []

        # 发送数据准备
        self.data_payloads = []
        self.packet_boundaries = []
        current_byte = 0

        for i in range(TOTAL_PACKETS):
            pkt_size = random.randint(MIN_PACKET_SIZE, MAX_PACKET_SIZE)
            # 生成可见文本数据
            data_str = f"[{i + 1:03d}/{TOTAL_PACKETS:03d}]" + "X" * (pkt_size - 11)
            if len(data_str) > pkt_size:
                data_str = data_str[:pkt_size]
            data = data_str.encode('utf-8')
            self.data_payloads.append(data)
            start_byte = current_byte
            end_byte = current_byte + len(data) - 1
            self.packet_boundaries.append((start_byte, end_byte))
            current_byte += len(data)

        # 日志
        self.log_file = open('run_log.txt', 'w', encoding='utf-8')
        self.running = True
        self.connected = False

    def log(self, event_type, seq=None, ack=None, detail='', rtt=None):
        timestamp = datetime.now().strftime('%H:%M:%S.%f')[:-3]
        log_msg = f"[{timestamp}] {event_type}"
        if seq is not None:
            log_msg += f" seq={seq}"
        if ack is not None:
            log_msg += f" ack={ack}"
        if rtt is not None:
            log_msg += f" rtt={rtt:.2f}ms"
        if detail:
            log_msg += f" {detail}"
        print(log_msg)
        self.log_file.write(log_msg + '\n')
        self.log_file.flush()

    def connect(self):
        """建立连接"""
        print(f"Connecting to {self.server_addr}...")

        # 发送SYN (8字节头)
        syn_packet = struct.pack('!BHHBH', TYPE_SYN, 0, 0, 0, STUDENT_ID_XOR)
        self.sock.sendto(syn_packet, self.server_addr)
        self.log('SYN_SENT', detail=f'StudentID_XOR={STUDENT_ID_XOR}, packet_len={len(syn_packet)}')

        try:
            self.sock.settimeout(5.0)
            data, addr = self.sock.recvfrom(2048)
            self.log('DEBUG', detail=f'Received response len={len(data)}')

            if len(data) >= 8:
                packet_type, seq, ack, length, student_id = struct.unpack('!BHHBH', data[:8])
                self.log('DEBUG', detail=f'type={packet_type}, seq={seq}, ack={ack}')

                if packet_type == TYPE_SYN_ACK:
                    self.log('SYN_ACK_RECV', ack=ack)
                    self.connected = True
                    print("Connection established!")
                    self.log('CONNECTED')
                    return True

        except socket.timeout:
            self.log('ERROR', detail='Connection timeout')
            return False
        except struct.error as e:
            self.log('ERROR', detail=f'Unpack error: {e}, data={data[:20]}')
            return False

        return False

    def send_packet(self, seq):
        """发送单个数据包"""
        if seq >= len(self.data_payloads):
            return

        payload = self.data_payloads[seq]
        start_byte, end_byte = self.packet_boundaries[seq]

        # 构造数据包: 头(8字节) + 数据
        packet = struct.pack('!BHHBH', TYPE_DATA, seq, 0, len(payload), STUDENT_ID_XOR) + payload

        send_time = time.time()
        self.packets[seq] = (payload, send_time, len(payload))

        self.sock.sendto(packet, self.server_addr)
        self.log('DATA_SENT', seq=seq, detail=f'bytes={start_byte}-{end_byte}, pkt_len={len(packet)}')
        print(f"第{seq + 1}个({start_byte}-{end_byte}字节)client端已经发送")

        return send_time

    def receive_ack(self):
        """接收ACK"""
        try:
            self.sock.settimeout(0.01)
            data, addr = self.sock.recvfrom(2048)

            if len(data) >= 8:
                packet_type, seq, ack, length, student_id = struct.unpack('!BHHBH', data[:8])

                if packet_type == TYPE_ACK:
                    self.log('ACK_RECV', ack=ack)
                    return ack
        except socket.timeout:
            pass
        except Exception as e:
            self.log('ERROR', detail=str(e))

        return None

    def handle_ack(self, ack_seq):
        """处理ACK"""
        if ack_seq - 1 in self.packets:
            payload, send_time, size = self.packets[ack_seq - 1]
            rtt = (time.time() - send_time) * 1000
            self.rtts.append(rtt)

            start_byte, end_byte = self.packet_boundaries[ack_seq - 1]
            print(f"第{ack_seq}个({start_byte}-{end_byte}字节)server端已经收到，RTT是{rtt:.2f} ms")
            self.log('DATA_ACKED', seq=ack_seq - 1, rtt=rtt)

        old_base = self.base
        self.base = max(self.base, ack_seq)

        for seq in range(old_base, self.base):
            if seq in self.packets:
                del self.packets[seq]

    def check_timeout(self):
        """检查超时"""
        current_time = time.time()
        timeout_occurred = False

        for seq, (payload, send_time, size) in list(self.packets.items()):
            if current_time - send_time > TIMEOUT_BASE:
                start_byte, end_byte = self.packet_boundaries[seq]
                print(f"重传第{seq + 1}个({start_byte}-{end_byte}字节)数据包")
                self.log('TIMEOUT_RETRANSMIT', seq=seq)

                packet = struct.pack('!BHHBH', TYPE_DATA, seq, 0, size, STUDENT_ID_XOR) + payload
                self.sock.sendto(packet, self.server_addr)
                self.packets[seq] = (payload, current_time, size)
                timeout_occurred = True

        return timeout_occurred

    def send_all_data(self):
        """发送所有数据"""
        total_sent = 0
        total_retrans = 0

        print(f"\n开始发送{TOTAL_PACKETS}个数据包...")
        print(f"窗口大小: {WINDOW_SIZE}字节, 超时时间: {TIMEOUT_BASE * 1000}ms\n")

        while self.base < TOTAL_PACKETS and self.running:
            # 发送窗口内的数据
            window_bytes = 0
            seq = self.base

            while seq < TOTAL_PACKETS and seq < self.next_seq:
                if seq < len(self.packet_boundaries):
                    window_bytes += self.packet_boundaries[seq][1] - self.packet_boundaries[seq][0] + 1
                seq += 1

            while self.next_seq < TOTAL_PACKETS:
                if self.next_seq < len(self.data_payloads):
                    next_pkt_size = len(self.data_payloads[self.next_seq])
                    if window_bytes + next_pkt_size <= WINDOW_SIZE:
                        self.send_packet(self.next_seq)
                        window_bytes += next_pkt_size
                        self.next_seq += 1
                        total_sent += 1
                    else:
                        break
                else:
                    break

            ack = self.receive_ack()
            if ack is not None:
                self.handle_ack(ack)

            if self.check_timeout():
                total_retrans += 1

            time.sleep(0.001)

        return total_sent, total_retrans

    def close(self):
        """关闭连接"""
        fin_packet = struct.pack('!BHHBH', TYPE_FIN, 0, 0, 0, STUDENT_ID_XOR)
        self.sock.sendto(fin_packet, self.server_addr)
        self.log('FIN_SENT')

        self.running = False
        self.sock.close()
        self.log_file.close()

    def print_statistics(self, total_sent, total_retrans):
        """打印统计"""
        print("\n" + "=" * 50)
        print("【汇总信息】")
        print("=" * 50)

        actual_sent = total_sent + total_retrans
        loss_rate = (total_retrans / actual_sent * 100) if actual_sent > 0 else 0
        print(f"丢包率: {loss_rate:.2f}% (总共发送{actual_sent}次, 重传{total_retrans}次)")

        if self.rtts:
            rtt_series = pd.Series(self.rtts)
            print(f"最大RTT: {rtt_series.max():.2f} ms")
            print(f"最小RTT: {rtt_series.min():.2f} ms")
            print(f"平均RTT: {rtt_series.mean():.2f} ms")
            print(f"RTT标准差: {rtt_series.std():.2f} ms")
        else:
            print("没有有效的RTT记录")


def main():
    import sys

    if len(sys.argv) < 3:
        print("Usage: python udpclient.py <server_ip> <server_port>")
        sys.exit(1)

    server_ip = sys.argv[1]
    server_port = int(sys.argv[2])

    print(f"Student ID last 4 digits: {STUDENT_ID_LAST4}")
    print(f"XOR with 0x5A3C = {STUDENT_ID_XOR}")

    client = UDPClient(server_ip, server_port)

    if not client.connect():
        print("Connection failed!")
        return

    total_sent, total_retrans = client.send_all_data()
    client.print_statistics(total_sent, total_retrans)
    client.close()


if __name__ == '__main__':
    main()