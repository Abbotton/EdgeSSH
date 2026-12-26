import type { SSHConnectionConfig, SSHJumpHost } from '../types';
import { SSHClient, type SSHClientEvents, type SSHCredentials } from '../ssh/client';
import type { SSHDuplex } from '../ssh/duplex';
import { assertPublicTarget } from './security';

export interface JumpHop {
  config: SSHJumpHost;
  nextAddress: string;
}

/** 在发出任何凭据前校验整条链。跳板只收到已校验的 IP，不能再次解析域名。 */
export async function verifyRoute(target: SSHConnectionConfig) {
  const hosts = target.jumpHosts ?? [];
  const route = [...hosts, target];
  if (route.some(host => host.port === 25)) throw new Error('Cloudflare Workers cannot connect to outbound TCP port 25');
  const addresses = await Promise.all(route.map(host => assertPublicTarget(host.host)));
  const jumps = hosts.map((config, i) => ({ config, nextAddress: addresses[i + 1][0] }));
  return { first: route[0], addresses: addresses[0], jumps };
}

/** 每一层单独握手和认证。只有最终目标能请求交互式指纹确认或向工作台报告状态。 */
export class SSHConnection {
  private readonly clients: SSHClient[] = [];
  private closed = false;

  constructor(
    socket: SSHDuplex,
    private readonly target: SSHCredentials,
    private readonly jumps: JumpHop[],
    private readonly events: SSHClientEvents,
  ) {
    this.addClient(socket, 0);
  }

  get client(): SSHClient { return this.clients[this.clients.length - 1]; }

  private addClient(socket: SSHDuplex, index: number): void {
    const jump = this.jumps[index];
    const events = jump ? { disconnected: this.events.disconnected } : this.events;
    this.clients.push(new SSHClient(socket, jump?.config ?? this.target, events));
  }

  async start(): Promise<void> {
    try {
      await this.client.start();
      for (const [index, hop] of this.jumps.entries()) {
        const next = this.jumps[index + 1]?.config ?? this.target;
        const stream = await this.client.openDirectTCPIP(hop.nextAddress, next.port);
        if (this.closed) throw new Error('SSH connection closed');
        this.addClient(stream, index + 1);
        await this.client.start();
      }
    } catch (error) {
      this.close();
      throw error;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    // 从内向外释放，尚未开始握手的主机也不能继续持有明文凭据。
    for (let i = this.clients.length - 1; i >= 0; i--) this.clients[i].close();
    for (const config of [this.target, ...this.jumps.map(hop => hop.config)]) {
      config.password = config.privateKey = config.keyPassphrase = undefined;
    }
  }
}
