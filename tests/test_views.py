from networkgrafo.ui import views


def lab_topology(hosts: int = 9) -> dict:
    nodes = [{"id": "me", "kind": "me", "label": "This machine", "detail": "192.168.56.50"},
             {"id": "gw", "kind": "gateway", "label": "Gateway", "detail": "192.168.56.1", "role": "firewall"},
             {"id": "internet", "kind": "internet", "label": "Internet", "detail": ""},
             {"id": "net", "kind": "network", "label": "192.168.56.0/24", "detail": "segment"}]
    edges = [["me", "gw"], ["gw", "internet"], ["gw", "net"]]
    for i in range(hosts):
        nodes.append({"id": f"h{i}", "kind": "host", "label": f"192.168.56.{10 + i}", "detail": "", "role": "server"})
        edges.append(["net", f"h{i}"])
    return {"root": "me", "nodes": nodes, "edges": edges}


def test_layout_places_every_node_without_overlaps():
    positions, grids = views.layout_topology(lab_topology(9))
    assert len(positions) == 13
    assert positions["me"][1] < positions["gw"][1] < positions["net"][1] < positions["h0"][1]
    # hosts go in a grid of GRID_COLS per row, not one endless row
    (net, rows), = grids
    assert net == "net" and [len(r) for r in rows] == [4, 4, 1]
    boxes = list(positions.values())
    for i, (x1, y1) in enumerate(boxes):
        for x2, y2 in boxes[i + 1:]:
            assert abs(x1 - x2) >= views.NODE_W or abs(y1 - y2) >= views.NODE_H


def test_layout_survives_odd_input():
    assert views.layout_topology({"nodes": [], "edges": []}) == ({}, [])
    looped = {"root": "a", "nodes": [{"id": "a", "kind": "me"}, {"id": "b", "kind": "hop"}],
              "edges": [["a", "b"], ["b", "a"]]}
    assert set(views.layout_topology(looped)[0]) == {"a", "b"}


def test_tags_and_colors():
    assert views.node_tag({"kind": "host", "role": "firewall"}) == "FW"
    assert views.node_tag({"kind": "gateway", "role": "router"}) == "RT"
    assert views.node_tag({"kind": "internet"}) == "WAN"
    assert views.node_color({"kind": "host", "role": "firewall"}) == views.ROLE_COLOR["firewall"]


def test_map_math():
    x, y = views.world_px(0, 0, 1)
    assert (x, y) == (256, 256)                       # the middle of a 512 px world
    points = views.unwrap([{"lon": -99.1}, {"lon": 153.0}], base_lon=-99.1)
    assert points[1]["lon"] == 153.0 - 360            # Mexico -> Australia goes over the Pacific
    assert views.fit_zoom([(19.4, -99.1)], 800, 600) == 5
    far = views.fit_zoom([(19.4, -99.1), (-27.5, -207.0)], 800, 600)
    near = views.fit_zoom([(19.4, -99.1), (25.7, -100.3)], 800, 600)
    assert views.MIN_ZOOM <= far < near <= 8


def test_tiles_are_tinted_green():
    from PIL import Image
    land = views.tint(Image.new("RGB", (4, 4), (60, 60, 60))).getpixel((0, 0))
    sea = views.tint(Image.new("RGB", (4, 4), (27, 27, 27))).getpixel((0, 0))
    assert land[1] > land[0] and land[1] > sea[1]


def test_history_lists_saved_results_newest_first(tmp_path):
    import json
    import os
    old = tmp_path / "map-20261201T100000Z.json"
    new = tmp_path / "map-20261209T161014Z.json"
    old.write_text(json.dumps(lab_topology(3)), encoding="utf-8")
    new.write_text(json.dumps({**lab_topology(9), "targets": ["192.168.56.0/24", "10.0.0.0/24", "10.1.0.0/24"]}),
                   encoding="utf-8")
    os.utime(old, (1, 1))
    (tmp_path / "map-scan-20261209T161014Z.json").write_text("{}", encoding="utf-8")   # not a topology
    items = views.history(tmp_path, "map-[0-9]*.json", views.describe_topology)
    assert [path for _, path in items] == [new, old]
    assert "192.168.56.0/24, 10.0.0.0/24 +1" in items[0][0] and "9 devices" in items[0][0]
    assert "192.168.56.0/24" in items[1][0] and "3 devices" in items[1][0]      # old files: from the nodes


def test_geo_history_label(tmp_path):
    import json
    path = tmp_path / "geo-20261209T164939Z.json"
    path.write_text(json.dumps({"me": {"city": "Guadalajara"}, "places": [{"ip": "45.33.32.156",
                    "label": "scanme.nmap.org"}, {"ip": "8.8.8.8", "label": ""}], "route": [{"ip": "1.1.1.1"}],
                                "route_target": "1.1.1.1"}), encoding="utf-8")
    label = views.describe_geo(path)
    assert "scanme.nmap.org, 8.8.8.8 (Guadalajara)" in label and "route to 1.1.1.1" in label
