import sys
import argparse
from amaranth import *
from amaranth.lib import data, wiring, stream, io, cdc
from amaranth.lib.wiring import Out

from glasgow.support import logging
from glasgow.gateware.stream import AsyncQueue
from glasgow.abstract import AbstractAssembly, GlasgowSupply, GlasgowPin, glasgow_ports
from glasgow.applet import GlasgowAppletError, GlasgowAppletV2


@glasgow_ports
class PulseRecvPorts:
    supply: GlasgowSupply = GlasgowSupply.field()
    """bus power (voltage reference of the inputs)"""
    pin: io.PortLike = GlasgowPin.field(power=supply, default=True)
    """the pin from which the pulses should be sampled"""

class PulseRecvComponent(wiring.Component):
    o_stream: Out(stream.Signature(8))

    def __init__(self, ports: SPIAnalyzerPorts):
        self._ports = ports

        super().__init__()

    def elaborate(self, platform):
        m = Module()
        print(platform.default_clk_frequency)

        insig = Signal()
        m.submodules.in_buf = in_buf   = io.Buffer("i", self._ports.pin)
        m.submodules        += cdc.FFSynchronizer(in_buf.i, insig)
        
        timestamp = Signal(31)
        m.d.sync += timestamp.eq(timestamp + 1)

        last = Signal()
        captured = Signal(32)
        bytes_remaining = Signal(range(4))
        with m.FSM():
            with m.State("init"):
                with m.If(last != insig):
                    m.d.sync += last.eq(insig)
                    m.d.sync += captured.eq(Cat(timestamp, insig))
                    m.d.sync += bytes_remaining.eq(3)
                    m.next = "emit"

            with m.State("emit"):
                m.d.comb += self.o_stream.p.eq(captured[:8])
                m.d.comb += self.o_stream.valid.eq(1)
                with m.If(self.o_stream.ready):
                    with m.If(bytes_remaining == 0):
                        m.next = "init"
                    with m.Else():
                        m.d.sync += bytes_remaining.eq(bytes_remaining - 1)
                        m.d.sync += captured.eq(captured[8:])

        return m

class PulseRecvInterface:
    def __init__(self, logger: logging.Logger, assembly: AbstractAssembly,
                 ports: PulseRecvPorts):
        self._logger = logger
        self._level  = logging.DEBUG if self._logger.name == __name__ else logging.TRACE

        component = assembly.add_submodule(PulseRecvComponent(ports))
        self._pipe = assembly.add_in_pipe(component.o_stream)

    def _log(self, message, *args):
        self._logger.log(self._level, "pulse recv: " + message, *args)

    async def capture(self):
        packet = await self._pipe.recv(4)
        return int.from_bytes(packet, 'little')


class PulseRecvApplet(GlasgowAppletV2):
    logger = logging.getLogger(__name__)
    help = "capture pulse-width waveforms"
    # May work on revA/B with a looser clock constraint on SCK and less RAM.
    required_revision = "C0"

    @classmethod
    def add_build_arguments(cls, parser, access):
        access.add_ports_arguments(parser, PulseRecvPorts)

    def build(self, args):
        with self.assembly.add_applet(self):
            ports = self.assembly.add_ports(PulseRecvPorts, args)
            self.iface = PulseRecvInterface(self.logger, self.assembly, ports)

    async def run(self, args):
        while True:
            packet = await self.iface.capture()
            print(hex(packet))
