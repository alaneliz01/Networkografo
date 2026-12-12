from networkgrafo.ui import tux_sprite
from networkgrafo.ui.gui import REACTIONS


def test_every_reaction_is_drawn():
    for reaction in REACTIONS:
        frames = tux_sprite.frames(reaction)
        assert len(frames) > 1, reaction
        for rows, delay in frames:
            assert delay >= 30
            assert len(rows) == tux_sprite.HEIGHT
            assert all(len(row) == tux_sprite.WIDTH for row in rows)
            assert set("".join(rows)) <= set(tux_sprite.PALETTE) | {"."}


def test_tux_has_his_signature_look():
    def pixels(reaction, frame=0):
        return "".join(tux_sprite.draw(tux_sprite.ANIMATIONS[reaction][frame][0]))
    idle = pixels("idle")
    for part in "JGOWL":          # black hoodie, green drawstrings, beak, face, laptop under his arm
        assert part in idle
    assert "r" in idle            # rim light so the black hoodie reads on a dark background
    assert "C" in pixels("scanning") and "D" in pixels("scanning")    # magnifier (glass and handle) at his eye
    working = pixels("working")
    assert "S" not in working and "m" in working                       # screen faces him: you see the lid, he glows
    assert "A" in pixels("drinking")                                   # water for the thirsty AI
    assert "E" in pixels("error") and "Q" in pixels("error")           # red screen and smoke
    assert "L" not in pixels("judging")                                # arms crossed, no laptop
    assert "X" in pixels("alert")                                      # the red "!"


def test_each_situation_has_its_reaction():
    from networkgrafo.ui.gui import reaction_for, summarize
    assert reaction_for("analyze") == "drinking"
    assert reaction_for("doctor") == "working"
    assert reaction_for("ports") == "scanning"
    assert summarize({}, 1, "es")[0] == "error"


def test_exports():
    rows = tux_sprite.draw(tux_sprite.BASE)
    data = tux_sprite.photo_rows(rows, 2, "#000000")
    assert data.count("{") == tux_sprite.HEIGHT * 2
    svg = tux_sprite.to_svg(rows)
    assert svg.startswith("<svg") and 'fill="#39ff14"' in svg and 'shape-rendering="crispEdges"' in svg
