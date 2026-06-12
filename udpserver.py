import socket
import struct
import random
import time
import threading
from datetime import datetime

# 协议常量
TYPE_SYN = 0x01
TYPE_SYN_ACK = 0x02
TYPE_DATA = 0x03
TYPE_ACK = 0x04
TYPE_FIN = 0x05

# 学号后4位 (241002311的后4位是2311)
STUDENT_ID_LAST4 = 2311
STUDENT_ID_XOR = STUDENT_ID_LAST4 ^ 0x5A3C  # 2311 ^ 23100 = 21307

# 丢包率 (0-1)
LOSS_RATE = 0.2


class UDPServer:
    def __init__(self, host='0.0.0.0', port=8888):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.running = True

        # 接收缓冲区
        self.received_packets = {}
        self.expected_seq = 0
        self.client_addr = None

        # 日志
        self.log_file = open('run_log.txt', 'w', encoding='utf-8')

    def log(self, event_type, seq=None, ack=None, detail=''):
        timestamp = datetime.now().strftime('%H:%M:%S.%f')[:-3]
        log_msg = f"[{timestamp}] {event_type}"
        if seq is not None:
            log_msg += f" seq={seq}"
        if ack is not None:
            log_msg += f" ack={ack}"
        if detail:
            log_msg += f" {detail}"
        print(log_msg)
        self.log_file.write(log_msg + '\n')
        self.log_file.flush()

    def verify_student_id(self, student_id):
        """验证StudentID字段"""
        decoded = student_id ^ 0x5A3C
        return 0 <= decoded <= 9999 and decoded == STUDENT_ID_LAST4

    def handle_syn(self, data, addr):
        """处理连接建立请求"""
        # SYN包格式: Type(1) + Seq(2) + Ack(2) + Len(1) + StudentID(2) = 8字节
        if len(data) < 8:
            self.log('ERROR', detail=f'SYN packet too short: {len(data)} bytes')
            return False

        try:
            packet_type, seq, ack, length, student_id = struct.unpack('!BHHBH', data[:8])
        except struct.error as e:
            self.log('ERROR', detail=f'Unpack error: {e}, data len={len(data)}')
            return False

        self.log('SYN_RECV', seq=seq, detail=f'StudentID={student_id}, from {addr}')

        if not self.verify_student_id(student_id):
            self.log('ERROR', detail=f'Invalid StudentID: {student_id}, decoded={student_id ^ 0x5A3C}')
            return False

        self.client_addr = addr
        self.log('SYN_RECV', seq=seq, detail=f'from {addr}, StudentID verified')

        # 发送SYN-ACK (也是8字节头，无数据)
        response = struct.pack('!BHHBH', TYPE_SYN_ACK, 0, seq + 1, 0, STUDENT_ID_XOR)
        self.sock.sendto(response, addr)
        self.log('SYN_ACK_SENT', ack=seq + 1, detail=f'to {addr}')

        return True

    def handle_data(self, data, addr):
        """处理数据包"""
        if len(data) < 8:
            self.log('ERROR', detail=f'DATA packet too short: {len(data)} bytes')
            return

        # 随机丢包模拟
        if random.random() < LOSS_RATE:
            self.log('DROP', detail='Packet dropped (simulated loss)')
            return

        try:
            packet_type, seq, ack, length, student_id = struct.unpack('!BHHBH', data[:8])
        except struct.error as e:
            self.log('ERROR', detail=f'Unpack error: {e}')
            return

        # 提取数据 (8字节头之后)
        payload = data[8:8 + length] if length > 0 else b''

        self.log('DATA_RECV', seq=seq, detail=f'len={length}, actual_recv={len(data)}')

        # 存储收到的数据
        self.received_packets[seq] = payload

        # 发送累积确认 - 找到连续的最大序号
        expected = self.expected_seq
        while expected in self.received_packets:
            expected += 1

        # 发送ACK
        ack_packet = struct.pack('!BHHBH', TYPE_ACK, 0, expected, 0, STUDENT_ID_XOR)
        self.sock.sendto(ack_packet, addr)
        self.log('ACK_SENT', ack=expected)

        # 更新期望序号
        self.expected_seq = expected

    def run(self):
        print(f"Server listening on {self.host}:{self.port}")
        print(f"StudentID XOR value: {STUDENT_ID_XOR}")
        self.log('SERVER_START', detail=f'port={self.port}')

        while self.running:
            try:
                self.sock.settimeout(1.0)
                data, addr = self.sock.recvfrom(2048)

                if len(data) < 1:
                    continue

                packet_type = struct.unpack('!B', data[:1])[0]
                self.log('DEBUG', detail=f'Received packet type={packet_type}, len={len(data)}')

                if packet_type == TYPE_SYN:
                    self.handle_syn(data, addr)
                elif packet_type == TYPE_DATA:
                    self.handle_data(data, addr)
                elif packet_type == TYPE_FIN:
                    self.log('FIN_RECV', detail='Connection closing')
                    break

            except socket.timeout:
                continue
            except Exception as e:
                self.log('ERROR', detail=str(e))

        self.cleanup()

    def cleanup(self):
        self.running = False
        self.sock.close()
        self.log_file.close()
        print(f"\nTotal packets received: {len(self.received_packets)}")


if __name__ == '__main__':
    import sys

    port = 8888
    if len(sys.argv) > 1:
        port = int(sys.argv[1])

    server = UDPServer(port=port)
    server.run()