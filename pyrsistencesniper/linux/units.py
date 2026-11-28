"""systemd managers: unit names, unit loading, user directories and state wording."""

from __future__ import annotations

import bisect
import functools
from collections.abc import Callable, Iterable, Iterator
from typing import NamedTuple, TypeVar, cast

from pyrsistencesniper.linux.systemd import (
    DROP_IN_SUFFIX,
    INSTANCE_MARK,
    MAX_UNIT_BYTES,
    TYPE_MARK,
    Directive,
    UnitSearch,
    drop_in_folders,
    is_drop_in_file,
    is_masked,
    is_unit_name,
    is_valid_alias,
    names_a_dash_prefix,
    read_settings,
    template_of,
    type_drop_in_folder,
)
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.passwd import Account
from pyrsistencesniper.posix.paths import join_path, split_path

_Folded = TypeVar("_Folded")

_GLOBAL_CONFIG_DIRECTORIES: tuple[str, ...] = (
    "/etc/xdg/systemd/user",
    "/etc/systemd/user",
    "/run/systemd/user",
)
_GLOBAL_DATA_DIRECTORIES: tuple[str, ...] = (
    "/usr/local/share/systemd/user",
    "/usr/share/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
)
GLOBAL_USER_UNIT_DIRECTORIES: tuple[str, ...] = (
    *_GLOBAL_CONFIG_DIRECTORIES,
    *_GLOBAL_DATA_DIRECTORIES,
)

_MAX_ALIAS_LOOKUPS = 32
_SAMPLE_INSTANCE = "x"


class UnitHome(NamedTuple):
    """An account, the unit names its own folders list, and its dependency links."""

    account: Account
    units: frozenset[str]
    links: dict[str, str]


class _Entry(NamedTuple):
    """A listed unit name: directory, link target, and whether it holds no file."""

    directory: str
    link_target: str
    into_search_path: bool
    no_file: bool


class _Step(NamedTuple):
    """A lookup of an alias walk: name, hop, and whether it falls back on a template."""

    name: str
    hop: int
    falls_back: bool


class _Resolution(NamedTuple):
    """What systemd makes of a name, and the lookups of the walks that got there."""

    fragment: str | None
    file: str | None
    file_missing: bool
    unit: str
    template: str
    steps: tuple[_Step, ...]
    template_steps: tuple[_Step, ...]


class _Link(NamedTuple):
    """A dependency link's resolution, its template, and that template's own walk."""

    resolution: _Resolution
    template: str
    template_walk: _Resolution | None


class _WalkTree:
    """Walks joined where they look up the same names from then on, rooted by end."""

    def __init__(self) -> None:
        self.children: list[list[int]] = []
        self.firsts: list[int] = []
        self.names: list[str] = []
        self.steps_named: dict[str, list[_Step]] = {}
        self.nodes: dict[_Step, int] = {}
        self.roots: dict[str | None, int] = {}

    def add(self, steps: tuple[_Step, ...], end: str | None, position: int = 0) -> None:
        """Add a walk once, first taken at a position after every walk added before."""
        if steps[0] in self.nodes:
            return
        node = self.roots.get(end)
        if node is None:
            node = self.roots[end] = self._new_node("", position)
        for step in reversed(steps):
            child = self.nodes.get(step)
            if child is None:
                child = self.nodes[step] = self._new_node(step.name, position)
                self.children[node].append(child)
                self.steps_named.setdefault(step.name, []).append(step)
            node = child

    def _new_node(self, name: str, position: int) -> int:
        """Return a node looking up a name, first reached by the walk at a position."""
        node = len(self.firsts)
        self.children.append([])
        self.firsts.append(position)
        self.names.append(name)
        return node


class _LinkForest(_WalkTree):
    """Links joined where their own walks look up the same names from then on."""

    def __init__(self, instance: str | None) -> None:
        super().__init__()
        self.instance = instance
        self.root_resolutions: dict[str | None, _Resolution] = {}
        self.template_trees: dict[_Step | None, _WalkTree] = {}

    def add_link(self, position: int, link: _Link) -> None:
        """Add the own walk of the link at a position, after every link before it."""
        resolution = link.resolution
        end = _own_walk_end(resolution)
        self.root_resolutions.setdefault(end, resolution)
        self.add(resolution.steps, end, position)
        if link.template_walk is None:
            return
        dead_end: tuple[_Step | None, ...] = (None,) if end == "" else ()
        for lookup in (*dead_end, *resolution.steps):
            tree = self.template_trees.setdefault(lookup, _WalkTree())
            tree.add(link.template_walk.steps, link.template_walk.fragment, position)


class _LinkIndex:
    """A search path's dependency links, resolved once for all loaders beside it."""

    def __init__(self, directories: tuple[str, ...]) -> None:
        self.directories = directories
        self.names: list[str] = []
        self.folders: list[str] = []
        self.first_named: dict[str, int] = {}
        self.forest = _LinkForest(None)
        self.templates = _WalkTree()
        self.targets_leaving_path: list[tuple[str, str]] = []
        self._links: list[_Link] = []
        self._filed: dict[tuple[str | None, str | None], list[int]] = {}
        self._forests: dict[tuple[str | None, str | None], _LinkForest] = {
            (None, None): self.forest
        }

    def add(self, name: str, folder: str, link: _Link) -> None:
        """Add the link of a folder that pulls a name in, after the links before it."""
        position = len(self.names)
        self.names.append(name)
        self.folders.append(folder)
        self.first_named.setdefault(name, position)
        self._links.append(link)
        self.forest.add_link(position, link)
        if link.template_walk is not None:
            self.templates.add(link.template_walk.steps, link.template_walk.fragment)
            instance = _instance_of(name)
            for key in (
                (instance, None),
                (None, link.template),
                (instance, link.template),
            ):
                self._filed.setdefault(key, []).append(position)

    def forest_of(self, instance: str | None, template: str | None) -> _LinkForest:
        """Return the forest of the instance links of an instance, template or both."""
        key = (instance, template)
        if key not in self._forests:
            forest = self._forests[key] = _LinkForest(instance)
            for position in self._filed.get(key, ()):
                forest.add_link(position, self._links[position])
        return self._forests[key]


class _AliasTable:
    """A search path's unit names, filed so the paths beside judge their changes."""

    def __init__(self, shapes: frozenset[str]) -> None:
        self.shapes = shapes
        self.walks: dict[str, _WalkTree] = {}
        self.template_walks: dict[str, _WalkTree] = {}
        self.falling_back: dict[tuple[str, str], list[tuple[str, frozenset[str]]]] = {}
        self.unfitted: dict[str, list[str]] = {}
        self.targets_leaving_path: list[tuple[str, str]] = []

    def add(self, alias: str, resolution: _Resolution) -> None:
        """File an alias by instance at its own walk, and at its template's after."""
        instance = _instance_of(alias)
        own = self.walks.setdefault(instance, _WalkTree())
        own.add(resolution.steps, _own_walk_end(resolution))
        if not resolution.template_steps:
            return
        templates = self.template_walks.setdefault(instance, _WalkTree())
        templates.add(resolution.template_steps, resolution.fragment)
        read = frozenset(step.name for step in resolution.steps)
        self.falling_back.setdefault((instance, template_of(alias)), []).append(
            (alias, read)
        )


class _ReadCache:
    """What a loader and the loaders made beside it have read of units and links."""

    def __init__(
        self, filesystem: PosixImage, read_text: Callable[[str, int], str]
    ) -> None:
        self._filesystem = filesystem
        self._read_text = read_text
        self._folded: dict[tuple[str, Callable[[list[Directive]], object]], object] = {}
        self._parsed: dict[str, tuple[list[Directive], bool]] = {}
        self._drop_ins: dict[str, list[str]] = {}
        self._unlisted_answers: dict[str, bool] = {}
        self._link_targets: dict[tuple[str, str], str] = {}
        self.link_indexes: dict[tuple[str, ...], _LinkIndex] = {}

    def folded(self, path: str, fold: Callable[[list[Directive]], _Folded]) -> _Folded:
        """Return what a fold makes of a file, once for every path leading to it."""
        real = self._filesystem.resolve(path)
        key = (real, fold)
        if key not in self._folded:
            self._folded[key] = fold(self._parse(path, real)[0])
        return cast(_Folded, self._folded[key])

    def header_refused(self, path: str) -> bool:
        """Report whether a refused section header ends a file, read once a file."""
        return self._parse(path, self._filesystem.resolve(path))[1]

    def _parse(self, path: str, real: str) -> tuple[list[Directive], bool]:
        """Return a file's settings and whether a refused header ends them."""
        if real not in self._parsed:
            text = self._read_text(path, MAX_UNIT_BYTES)
            self._parsed[real] = read_settings(text, path)
        return self._parsed[real]

    def drop_ins(self, folder: str) -> list[str]:
        """Return the drop-in file names systemd reads in the folder a path leads to."""
        real = self._filesystem.resolve(folder)
        if real not in self._drop_ins:
            self._drop_ins[real] = list(
                filter(is_drop_in_file, self._filesystem.list_names(folder))
            )
        return self._drop_ins[real]

    def link_target(self, directory: str, name: str) -> str:
        """Return where a listed name's link leads, read once for all loaders beside."""
        key = (directory, name)
        if key not in self._link_targets:
            self._link_targets[key] = self._simplified_target(directory, name)
        return self._link_targets[key]

    def _simplified_target(self, directory: str, name: str) -> str:
        """Return a name's own link target made absolute, its folders resolved."""
        target = self._filesystem.link_target(f"{directory}/{name}")
        if not target:
            return ""
        absolute = target if target.startswith("/") else f"{directory}/{target}"
        parts = split_path(absolute)
        if parts and parts[-1] != "..":
            folder = self._filesystem.resolve(join_path(parts[:-1])).rstrip("/")
            return f"{folder}/{parts[-1]}"
        return self._filesystem.resolve(join_path(parts))

    def holds_no_file(self, directory: str, name: str, listed: frozenset[str]) -> bool:
        """Report whether a directory shows no file of a name, unlisted names alike."""
        if name in listed:
            return self._shows_no_file(f"{directory}/{name}")
        if directory not in self._unlisted_answers:
            answer = self._shows_no_file(f"{directory}/{name}")
            self._unlisted_answers[directory] = answer
        return self._unlisted_answers[directory]

    def _shows_no_file(self, path: str) -> bool:
        """Report whether the tree shows no file at a path, or no folder on its way."""
        known = self._filesystem.is_file(path)
        while known is None and path.count("/") > 1:
            path = path.rpartition("/")[0]
            known = self._filesystem.is_dir(path)
        return known is False


class UnitLoader(UnitSearch):
    """A unit search that reads each unit the way its manager loads it."""

    def __init__(
        self,
        filesystem: PosixImage,
        directories: tuple[str, ...],
        read_text: Callable[[str, int], str],
    ) -> None:
        super().__init__(filesystem, directories)
        self._read_text = read_text
        self._cache = _ReadCache(filesystem, read_text)
        self._entries: dict[str, list[_Entry]] = {}
        self._resolutions: dict[str, _Resolution] = {}
        self._unit_files: dict[str, str | None] = {}
        self._loaded: dict[str, str | None] = {}
        self._base: UnitLoader | None = None
        self._judged: tuple[frozenset[str], dict[str, list[str]]] | None = None
        self._walk_ends: dict[_Step, str | None] = {}
        self._tree_ends: dict[_WalkTree, dict[str | None, list[_Step]]] = {}

    def beside(self, directories: tuple[str, ...]) -> UnitLoader:
        """Return the search of another path, listing and reading shared parts once."""
        fresh = tuple(each for each in directories if each not in self._names)
        other = UnitLoader(self._filesystem, fresh, self._read_text)
        names = self._names | other._names
        listed = self._listed | other._listed
        other._directories = directories
        other._names = {directory: names[directory] for directory in directories}
        other._listed = {directory: listed[directory] for directory in directories}
        other._cache = self._cache
        kept = tuple(each for each in directories if each in self._listed)
        if kept == self._directories:
            other._base = self
        return other

    def lists(self, path: str) -> bool:
        """Report whether a directory of the search path lists an entry at a path."""
        directory, _, name = path.rpartition("/")
        return name in self._listed.get(directory, frozenset())

    def unit_named(self, name: str) -> str:
        """Return the unit a name stands for once its valid alias links are followed."""
        return self._resolution(name).unit

    def loaded_template(self, name: str) -> str:
        """Return the template whose file a name loads, empty for any other name."""
        return self._resolution(name).template

    def names_pulled_in(self, name: str) -> tuple[str, ...]:
        """Return what a link of a name pulls in: itself, its unit and its template."""
        resolution = self._resolution(name)
        named = (name, resolution.unit, resolution.template)
        return tuple(dict.fromkeys(each for each in named if each))

    def link_index(self) -> _LinkIndex:
        """Return the dependency links of this search path, each resolved once."""
        indexes = self._cache.link_indexes
        if self._directories not in indexes:
            indexes[self._directories] = self._indexed_links()
        return indexes[self._directories]

    def changed_names(self, index: _LinkIndex) -> frozenset[str]:
        """Return the names this path may resolve unlike the narrower path indexed."""
        extra = [each for each in self._directories if each not in index.directories]
        names = {
            name.removesuffix(DROP_IN_SUFFIX)
            for directory in extra
            for name in self._listed[directory]
        }
        names.update(self._names_linked_into(extra, index.targets_leaving_path))
        return frozenset(names)

    def keeps_template_file(self, name: str) -> bool:
        """Report whether an instance name leads to no file, or to its template's."""
        return self._followed(name)[0] in ("", template_of(name))

    def _indexed_links(self) -> _LinkIndex:
        """Resolve each dependency link and its template once, joining their walks."""
        index = _LinkIndex(self._directories)
        for link, folder in (self.dependency_links() or {}).items():
            name = _depended_on(self, link, folder)
            template = _template_group(name)
            walk = self._resolution(template) if template else None
            index.add(name, folder, _Link(self._resolution(name), template, walk))
        index.targets_leaving_path = self._targets_leaving_path(
            {*index.forest.steps_named, *index.templates.steps_named}
        )
        return index

    def _targets_leaving_path(self, names: Iterable[str]) -> list[tuple[str, str]]:
        """Return the link targets of some listed names that lead out of the path."""
        return sorted(
            {
                (entry.link_target, name)
                for name in names
                for entry in self._entries_of(name)
                if entry.link_target and not entry.into_search_path
            }
        )

    def _names_linked_into(
        self, directories: list[str], targets: list[tuple[str, str]]
    ) -> set[str]:
        """Return the names whose links out of a narrower path lead into directories."""
        names: set[str] = set()
        for directory in directories:
            root = self._filesystem.resolve(directory).rstrip("/")
            place = bisect.bisect_left(targets, (root,))
            while place < len(targets) and targets[place][0].startswith(root):
                target, name = targets[place]
                if f"{target}/".startswith(f"{root}/"):
                    names.add(name)
                place += 1
        return names

    def _resolution(self, name: str) -> _Resolution:
        """Return what systemd makes of a name, worked out once."""
        if name not in self._resolutions:
            fragment, steps, template_steps = self._fragment(name)
            file, missing = self._file_state(fragment) if fragment else (None, False)
            unit = self._unit_loading(fragment, _instance_of(name), file, missing)
            self._resolutions[name] = _Resolution(
                fragment,
                file,
                missing,
                unit or name,
                self._template_loaded(name, fragment),
                steps,
                template_steps,
            )
        return self._resolutions[name]

    def _fragment(
        self, name: str
    ) -> tuple[str | None, tuple[_Step, ...], tuple[_Step, ...]]:
        """Return the name whose file a name loads, and the steps of its walks."""
        fragment, steps = self._followed(name)
        template = template_of(name)
        if fragment == "" and template != name:
            template_fragment, template_steps = self._followed(template)
            return template_fragment, steps, template_steps
        return fragment, steps, ()

    def _followed(self, name: str) -> tuple[str | None, tuple[_Step, ...]]:
        """Return where a name's alias links end, empty or None on a loop, and steps."""
        steps: list[_Step] = []
        current = name
        for hop in range(_MAX_ALIAS_LOOKUPS):
            steps.append(_Step(current, hop, falls_back=False))
            directory, target = self._entry_directory(current)
            template = template_of(current)
            if not directory and current not in (name, template):
                current = template
                steps.append(_Step(current, hop, falls_back=True))
                directory, target = self._entry_directory(current)
            if not directory:
                return "", tuple(steps)
            if not target:
                return current, tuple(steps)
            current = target
        return None, tuple(steps)

    def _file_state(self, fragment: str) -> tuple[str, bool]:
        """Return the path of a name's unit file entry, and if the tree lacks it."""
        directory, _ = self._entry_directory(fragment)
        file = self._file_at(directory, fragment)
        return file, bool(file and self._filesystem.is_file(file) is False)

    def _unit_loading(
        self, fragment: str | None, instance: str, file: str | None, missing: bool
    ) -> str:
        """Return the unit names of an instance loading a fragment stand for."""
        # systemd renames a unit once its file opens, an instance after its template's
        # instance only where that name leads to the same unmasked file.
        if not fragment or missing:
            return ""
        unit = _instanced(fragment, instance)
        if unit == fragment:
            return fragment
        if not file or not self.keeps_template_file(unit):
            return ""
        return unit

    def _template_loaded(self, name: str, fragment: str | None) -> str:
        """Return the template a name loads, drop-ins alone standing for its file."""
        if fragment:
            return fragment if _is_template(fragment) else ""
        template = template_of(name)
        if fragment is None or template == name or self.unit_file(template) is None:
            return ""
        return template

    def _entry_directory(self, name: str) -> tuple[str, str]:
        """Return where a name has a file, mask or valid alias, and the name aliased."""
        for entry in self._entries_of(name):
            if entry.no_file:
                continue
            if not entry.into_search_path:
                return entry.directory, ""
            if is_valid_alias(name, entry.link_target):
                return entry.directory, entry.link_target.rpartition("/")[2]
        return "", ""

    def _entries_of(self, name: str) -> list[_Entry]:
        """Return each directory listing a name, judged by where its own link leads."""
        if name not in self._entries:
            self._entries[name] = [
                self._entry(directory, name)
                for directory in self._directories
                if name in self._listed[directory]
            ]
        return self._entries[name]

    def _entry(self, directory: str, name: str) -> _Entry:
        """Judge a listed name by its own link target, as systemd resolves links."""
        target = self._cache.link_target(directory, name)
        into_search_path = bool(target) and any(
            f"{target}/".startswith(f"{root}/") for root in self._search_roots
        )
        no_file = not target and (
            self._filesystem.is_file(f"{directory}/{name}") is False
        )
        return _Entry(directory, target, into_search_path, no_file)

    @functools.cached_property
    def _search_roots(self) -> tuple[str, ...]:
        """Return each directory of the search path with its links followed."""
        return tuple(
            self._filesystem.resolve(directory).rstrip("/")
            for directory in self._directories
        )

    def _file_at(self, directory: str, name: str) -> str:
        """Return the path of a unit file a directory lists, empty when it masks."""
        path = f"{directory}/{name}"
        return "" if is_masked(self._filesystem, path) else path

    def unit_file(self, name: str) -> str | None:
        """Return the file in force for a unit, empty when masked, None for none."""
        if name not in self._unit_files:
            self._unit_files[name] = self._find_unit_file(name)
        return self._unit_files[name]

    def _find_unit_file(self, name: str) -> str | None:
        """Return the first unit file of a name, or its path beside a drop-in folder."""
        directory, alias = self._entry_directory(name)
        if alias:
            return "" if self._resolution(name).file == "" else None
        if directory:
            return self._file_at(directory, name)
        if names_a_dash_prefix(name):
            return None
        folder = name + DROP_IN_SUFFIX
        return next(
            (
                f"{directory}/{name}"
                for directory in self._directories
                if folder in self._listed[directory]
            ),
            None,
        )

    def from_template(self, name: str) -> bool:
        """Report whether a name is an unmasked instance without a file of its own."""
        if template_of(name) == name:
            return False
        own = self.unit_file(name)
        if own == "":
            return False
        return own is None or not self._filesystem.is_file(own)

    def loaded_from(self, name: str) -> str | None:
        """Return the file a unit is loaded from, empty when masked, None for none."""
        if name not in self._loaded:
            self._loaded[name] = self._load(name)
        return self._loaded[name]

    def _load(self, name: str) -> str | None:
        """Return the file a unit loads, an aliased instance's where its links lead."""
        template = template_of(name)
        if template != name and self._entry_directory(name)[1]:
            return self._resolution(name).file
        loaded = self.unit_file(name)
        if self.from_template(name):
            template_file = self.unit_file(template)
            loaded = loaded if template_file is None else template_file
        if not loaded or self._filesystem.size(loaded) is not None:
            return loaded
        if self._has_no_file(name, template):
            return None
        return loaded

    def _has_no_file(self, name: str, template: str) -> bool:
        """Report whether the tree shows no directory holding a file of either name."""
        return all(
            self._cache.holds_no_file(directory, candidate, self._listed[directory])
            for directory in self._directories
            for candidate in dict.fromkeys((name, template))
        )

    def sources(self, unit_file: str, name: str) -> list[str]:
        """Return the unit file, then the drop-ins of the unit's names by file name."""
        return [unit_file, *self._drop_in_files(self._names_of(name))]

    def _drop_in_files(self, names: list[str]) -> list[str]:
        """Return the drop-in files of a unit's names, each from its first folder."""
        files: dict[str, str] = {}
        for folder in self._drop_in_folder_paths(names):
            for entry in self._cache.drop_ins(folder):
                files.setdefault(entry, f"{folder}/{entry}")
        return [files[entry] for entry in sorted(files)]

    def _drop_in_folder_paths(self, names: list[str]) -> Iterator[str]:
        """Yield the drop-in folders of a unit's names, then its type's, by priority."""
        for name in names:
            folders = drop_in_folders(name)
            for directory in self._directories:
                listed = self._listed[directory]
                yield from (f"{directory}/{each}" for each in folders if each in listed)
        type_folder = type_drop_in_folder(names[0])
        for directory in self._directories:
            if type_folder in self._listed[directory]:
                yield f"{directory}/{type_folder}"

    def _names_of(self, name: str) -> list[str]:
        """Return a unit's names: the one given, the unit's own, then its aliases."""
        unit = self.unit_named(name)
        named = [name, unit, *self._aliases_of(unit)]
        template = template_of(unit)
        if template != unit:
            instance = _instance_of(unit)
            instanced = (
                _instanced(each, instance) for each in self._aliases_of(template)
            )
            named.extend(each for each in instanced if self.unit_named(each) == unit)
        return list(dict.fromkeys(named))

    def _aliases_of(self, unit: str) -> list[str]:
        """Return the valid aliases leading to a unit that may own drop-ins, by name."""
        base = self._base or self
        if self._judged is None:
            self._judged = self._judged_beside(base)
        changed, judged = self._judged
        table = base._alias_table
        instance = _instance_of(unit)
        aliases = set(judged.get(unit, ()))
        for fragment in dict.fromkeys((unit, template_of(unit))):
            state = self._file_state(fragment)
            if self._unit_loading(fragment, instance, *state) != unit:
                continue
            walks = table.walks.get(instance)
            aliases.update(self._walks_ending(walks, fragment, changed))
            if fragment != unit:
                aliases.update(self._dead_ending(table, instance, fragment, changed))
        return sorted(aliases)

    def _dead_ending(
        self, table: _AliasTable, instance: str, template: str, changed: frozenset[str]
    ) -> Iterator[str]:
        """Yield the aliases of an instance loading a template by their own."""
        templates = table.template_walks.get(instance)
        for each in self._walks_ending(templates, template, changed):
            for alias, read in table.falling_back.get((instance, each), ()):
                if read.isdisjoint(changed):
                    yield alias
        walks = table.walks.get(instance)
        if walks is None:
            return
        for step in self._ends_of(walks, changed).get("", ()):
            for alias in _walks_past(walks, walks.nodes[step], changed):
                if self._resolution(template_of(alias)).fragment == template:
                    yield alias

    def _walks_ending(
        self, tree: _WalkTree | None, fragment: str, changed: frozenset[str]
    ) -> Iterator[str]:
        """Yield the names whose walks along a tree end at a fragment on this path."""
        if tree is None:
            return
        root = tree.roots.get(fragment)
        if root is not None:
            yield from _walks_past(tree, root, changed)
        for step in self._ends_of(tree, changed).get(fragment, ()):
            yield from _walks_past(tree, tree.nodes[step], changed)

    def _ends_of(
        self, tree: _WalkTree, changed: frozenset[str]
    ) -> dict[str | None, list[_Step]]:
        """Group the lookups of changed names in a tree by where walks past them end."""
        if tree not in self._tree_ends:
            ends: dict[str | None, list[_Step]] = {}
            for name in changed:
                for step in tree.steps_named.get(name, ()):
                    taker = next(_walks_past(tree, tree.nodes[step], changed), "")
                    if taker:
                        ends.setdefault(self._end_past(step, taker), []).append(step)
            self._tree_ends[tree] = ends
        return self._tree_ends[tree]

    def _end_past(self, step: _Step, name: str) -> str | None:
        """Return where walks past a lookup end, from one name whose walk takes it."""
        if step not in self._walk_ends:
            self._walk_ends[step] = _own_walk_end(self._resolution(name))
        return self._walk_ends[step]

    @functools.cached_property
    def _alias_table(self) -> _AliasTable:
        """File each listed unit name once a path, by its walks or folder shapes."""
        listed = sorted({name for names in self._listed.values() for name in names})
        shapes = frozenset(
            _folder_shape(name) for name in listed if name.endswith(DROP_IN_SUFFIX)
        )
        table = _AliasTable(shapes)
        read: set[str] = set()
        for name in filter(is_unit_name, listed):
            if not _may_own_drop_ins(name, shapes):
                for shape in _folder_shapes(name):
                    table.unfitted.setdefault(shape, []).append(name)
                continue
            read.add(name)
            if self._entry_directory(name)[1]:
                resolution = self._resolution(name)
                table.add(name, resolution)
                steps = (*resolution.steps, *resolution.template_steps)
                read.update(step.name for step in steps)
        table.targets_leaving_path = self._targets_leaving_path(read)
        return table

    def _judged_beside(
        self, base: UnitLoader
    ) -> tuple[frozenset[str], dict[str, list[str]]]:
        """Return the names that may resolve unlike the base, and the aliases judged."""
        table = base._alias_table
        extra = [each for each in self._directories if each not in base._listed]
        own = {name for directory in extra for name in self._listed[directory]}
        own_shapes = frozenset(
            _folder_shape(name) for name in own if name.endswith(DROP_IN_SUFFIX)
        )
        changed = own | self._names_linked_into(extra, table.targets_leaving_path)
        judged = {
            *changed,
            *(each for shape in own_shapes for each in table.unfitted.get(shape, ())),
        }
        aliases: dict[str, list[str]] = {}
        for name in sorted(judged):
            if (
                is_unit_name(name)
                and _may_own_drop_ins(name, table.shapes, own_shapes)
                and self._entry_directory(name)[1]
            ):
                aliases.setdefault(self.unit_named(name), []).append(name)
        return frozenset(changed), aliases

    def header_refused(self, unit_file: str) -> bool:
        """Report whether a refused section header ends the parse of a unit file."""
        return self._cache.header_refused(unit_file)

    def folded(
        self, paths: Iterable[str], fold: Callable[[list[Directive]], _Folded]
    ) -> list[_Folded]:
        """Return what a fold makes of each given file, in the order of the files."""
        return [self._cache.folded(path, fold) for path in paths]


def _home_directories(home: str) -> tuple[str, str, str]:
    """Return the unit directories below a home, in the order they are searched."""
    base = home.rstrip("/")
    return (
        f"{base}/.config/systemd/user.control",
        f"{base}/.config/systemd/user",
        f"{base}/.local/share/systemd/user",
    )


def user_unit_directories(home: str) -> tuple[str, ...]:
    """Return the unit search path of an account's user manager, highest first."""
    control, config, data = _home_directories(home)
    return (
        control,
        config,
        *_GLOBAL_CONFIG_DIRECTORIES,
        data,
        *_GLOBAL_DATA_DIRECTORIES,
    )


def unit_homes(
    filesystem: PosixImage,
    accounts: Iterable[Account],
    read_text: Callable[[str, int], str],  # noqa: ARG001
) -> list[UnitHome]:
    """Return the accounts whose own unit directories hold anything."""
    homes: list[UnitHome] = []
    for account in accounts:
        directories = _home_directories(account.home)
        names = [
            name
            for directory in directories
            for name in filesystem.list_names(directory)
        ]
        if not names:
            continue
        units = frozenset(name.removesuffix(DROP_IN_SUFFIX) for name in names)
        links = UnitSearch(filesystem, directories).dependency_links() or {}
        homes.append(UnitHome(account, units, links))
    return homes


def _home_path(home: UnitHome) -> str:
    """Return the home directory of an account as the path it names."""
    return home.account.home.rstrip("/") or "/"


def lies_in_unit_directories(home: UnitHome, path: str) -> bool:
    """Report whether a path lies in one of the unit directories below a home."""
    directories = _home_directories(home.account.home)
    return any(path.startswith(f"{directory}/") for directory in directories)


def shaped_below(home: UnitHome, names: Iterable[str]) -> set[str]:
    """Return the names whose drop-in folders, own, prefix or type, a home lists."""
    return {
        name
        for name in names
        if any(
            folder.removesuffix(DROP_IN_SUFFIX) in home.units
            for folder in (*drop_in_folders(name), type_drop_in_folder(name))
        )
    }


def _instance_of(name: str) -> str:
    """Return the instance of a unit name: what its first @ and last dot enclose."""
    return name.partition(INSTANCE_MARK)[2].rpartition(TYPE_MARK)[0]


def _is_template(name: str) -> bool:
    """Report whether a name is a template, its last dot right after its first @."""
    return name.partition(INSTANCE_MARK)[2].rfind(TYPE_MARK) == 0


def _instanced(unit: str, instance: str) -> str:
    """Return a template name with an instance filled in, any other name as it is."""
    if not (instance and _is_template(unit)):
        return unit
    prefix, mark, rest = unit.partition(INSTANCE_MARK)
    return f"{prefix}{mark}{instance}{rest}"


def _folder_shape(folder: str) -> str:
    """Return a drop-in folder name with any instance left out of its unit name."""
    return template_of(folder.removesuffix(DROP_IN_SUFFIX)) + DROP_IN_SUFFIX


def _folder_shapes(alias: str) -> set[str]:
    """Return the shapes of the drop-in folders an alias and its instances read."""
    folders = drop_in_folders(_instanced(alias, _SAMPLE_INSTANCE))
    return {_folder_shape(folder) for folder in folders}


def _may_own_drop_ins(alias: str, *shapes: frozenset[str]) -> bool:
    """Report whether a listed folder may hold drop-ins of an alias or its instances."""
    own = _folder_shapes(alias)
    return any(not own.isdisjoint(each) for each in shapes)


def _depended_on(search: UnitLoader, link: str, folder: str) -> str:
    """Return the unit a dependency link names, a template filled in for its folder."""
    owner = folder.rpartition(TYPE_MARK)[0]
    if not _is_template(link) or _is_template(owner):
        return link
    instance = _instance_of(owner)
    if not instance:
        instance = search.unit_named(owner).rpartition(TYPE_MARK)[0]
    return _instanced(link, instance)


def _own_walk_end(resolution: _Resolution) -> str | None:
    """Return where a name's own walk ends, empty where it falls back on a template."""
    return "" if resolution.template_steps else resolution.fragment


def _template_group(name: str) -> str:
    """Return the template a name falls back on, empty for a name that has none."""
    template = template_of(name)
    return "" if template == name else template


def _walks_past(tree: _WalkTree, node: int, changed: frozenset[str]) -> Iterator[str]:
    """Yield the names whose walks reach a node of a tree past no other changed name."""
    pending: list[Iterator[int]] = [iter((node,))]
    while pending:
        current = next(pending[-1], None)
        if current is None:
            pending.pop()
        elif tree.children[current]:
            children = tree.children[current]
            pending.append(each for each in children if tree.names[each] not in changed)
        else:
            yield tree.names[current]


def _precedes(position: int, bound: int | None) -> bool:
    """Report whether a link position comes before a bound, as all do before none."""
    return bound is None or position < bound


def _loads_unmasked(resolution: _Resolution) -> bool:
    """Report whether a name loads an unmasked file the tree may hold."""
    return bool(resolution.file) and not resolution.file_missing


def _pulled_in(search: UnitLoader, links: dict[str, str]) -> dict[str, str]:
    """Map each name the links pull in to the folder of the first one that does."""
    units: dict[str, str] = {}
    for link, folder in links.items():
        for name in search.names_pulled_in(_depended_on(search, link, folder)):
            units.setdefault(name, folder)
    return units


def instance_links(
    search: UnitLoader, links: dict[str, str]
) -> dict[str, list[tuple[str, str]]]:
    """Group the links of instances that load a template's file by that template."""
    grouped: dict[str, list[tuple[str, str]]] = {}
    for name, folder in links.items():
        template = search.loaded_template(name)
        if template and template_of(name) != name:
            grouped.setdefault(template, []).append((name, folder))
    return grouped


def manager_links(search: UnitLoader) -> dict[str, str] | None:
    """Map link names and the units they pull in to their folders, None if unknown."""
    links = search.dependency_links()
    return None if links is None else _pulled_in(search, links)


class _ForestView:
    """What the changed names of one account do to a forest of shared links."""

    def __init__(self, forest: _LinkForest, account: AccountLinks) -> None:
        self._forest = forest
        self._account = account
        self._kept: dict[int, int | None] = {}
        self._ends: dict[str | None, list[tuple[int, _Resolution]]] = {}
        self._dead_ends: list[_Step | None] = [None] if "" in forest.roots else []
        for name in account._changed:
            for step in forest.steps_named.get(name, ()):
                self._end_past(step)

    def _end_past(self, step: _Step) -> None:
        """Note what the first links reaching a changed lookup now load."""
        first = self._first_below(self._forest.nodes[step])
        if first is None:
            return
        resolution = self._account._walk_past(step, first)
        if resolution is None:
            self._dead_ends.append(step)
        else:
            self._ends.setdefault(resolution.fragment, []).append((first, resolution))

    def _is_changed(self, node: int) -> bool:
        """Report whether a node looks up a name this account may resolve anew."""
        return self._forest.names[node] in self._account._changed

    def first_ending(
        self, fragment: str, takes: Callable[[_Resolution], bool]
    ) -> int | None:
        """Return the first link that now loads a fragment, its file passing a test."""
        firsts = [
            first
            for first, resolution in self._ends.get(fragment, ())
            if takes(resolution)
        ]
        root = self._forest.roots.get(fragment) if fragment else None
        if root is not None and takes(self._forest.root_resolutions[fragment]):
            kept = self._first_kept(root)
            if kept is not None:
                firsts.append(kept)
        best = min(firsts, default=None)
        dead = self._first_dead(fragment, best)
        if dead is not None and takes(self._account._resolved(dead)):
            return dead
        return best

    def _first_dead(self, fragment: str, bound: int | None) -> int | None:
        """Return the first link before a bound loading a fragment by its template."""
        found: int | None = None
        for step in self._dead_ends:
            tree = self._forest.template_trees.get(step)
            if tree is None:
                continue
            moved = self._account._template_ends.get(fragment, ())
            for start in (tree.roots.get(fragment), *map(tree.nodes.get, moved)):
                if start is None or not _precedes(tree.firsts[start], bound):
                    continue
                reached = self._first_by_template(tree, start, step, bound)
                if reached is not None and _precedes(reached, bound):
                    found = bound = reached
        return found

    def _first_by_template(
        self, tree: _WalkTree, node: int, step: _Step | None, bound: int | None
    ) -> int | None:
        """Return a first link reaching a dead end by a template below, to a bound."""
        children = tree.children[node]
        if not children:
            view = self._account._view_of(self._forest, tree.names[node])
            return view.first_at(step)
        found: int | None = None
        for child in children:
            if not _precedes(tree.firsts[child], bound):
                break
            if tree.names[child] in self._account._changed:
                continue
            reached = self._first_by_template(tree, child, step, bound)
            if reached is not None and _precedes(reached, bound):
                found = bound = reached
        return found

    def first_at(self, step: _Step | None) -> int | None:
        """Return the first link reaching a lookup, or the dead end, past no change."""
        if step is not None:
            node = self._forest.nodes.get(step)
            return None if node is None else self._first_below(node)
        root = self._forest.roots.get("")
        return None if root is None else self._first_kept(root)

    def _first_kept(self, root: int) -> int | None:
        """Return the first link that reaches a root past no changed node."""
        if root not in self._kept:
            self._kept[root] = self._first_below(root)
        return self._kept[root]

    def _first_below(self, node: int) -> int | None:
        """Return the first link that reaches a node past no changed node."""
        children = self._forest.children[node]
        if not children:
            return self._forest.firsts[node]
        return self._first_among(
            child for child in children if not self._is_changed(child)
        )

    def _first_among(self, nodes: Iterable[int]) -> int | None:
        """Return the first link reaching one of some nodes past no changed node."""
        best: int | None = None
        for node in nodes:
            if not _precedes(self._forest.firsts[node], best):
                break
            found = self._first_below(node)
            if found is not None and _precedes(found, best):
                best = found
        return best


class AccountLinks:
    """What the dependency links pull into the user manager of one account."""

    def __init__(
        self,
        home: UnitHome,
        search: UnitLoader,
        links: dict[str, str] | None,
    ) -> None:
        self._search = search
        self._index = search.beside(GLOBAL_USER_UNIT_DIRECTORIES).link_index()
        self._changed = search.changed_names(self._index)
        self._template_ends = search._ends_of(self._index.templates, self._changed)
        self._views: dict[_LinkForest, _ForestView] = {}
        self._walks: dict[_Step, _Resolution | None] = {}
        self._own = _pulled_in(search, home.links)
        self._known = links is not None or bool(home.links)

    def state(self, unit: str) -> str:
        """Say whether this manager pulls a unit in, or nothing when that is unknown."""
        name = unit.rpartition("/")[2]
        folder = self._own.get(name) or self._shared_folder(name)
        return _state(folder, known=self._known)

    def _shared_folder(self, name: str) -> str:
        """Return the folder of the first shared link that pulls a unit in here."""
        firsts = (
            self._index.first_named.get(name),
            self._first_loading(name),
            self._first_renamed(name),
            self._first_loading_template(name),
        )
        first = min((each for each in firsts if each is not None), default=None)
        return "" if first is None else self._index.folders[first]

    def _first_loading(self, name: str) -> int | None:
        """Return the first link whose walk here ends at the file of a unit's name."""
        template = _is_template(name)
        return self._view(self._index.forest).first_ending(
            name, lambda resolution: template or not resolution.file_missing
        )

    def _first_renamed(self, name: str) -> int | None:
        """Return the first instance link renamed to a name as it loads the template."""
        template = template_of(name)
        if template == name or not self._search.keeps_template_file(name):
            return None
        forest = self._index.forest_of(_instance_of(name), None)
        return self._view(forest).first_ending(template, _loads_unmasked)

    def _first_loading_template(self, name: str) -> int | None:
        """Return the first instance link loading a template known by drop-ins alone."""
        if not _is_template(name) or self._search.unit_file(name) is None:
            return None
        forest = self._index.forest_of(None, name)
        return self._view(forest).first_ending("", lambda _resolution: True)

    def _view(self, forest: _LinkForest) -> _ForestView:
        """Return what this account's changed names do to a forest of shared links."""
        if forest not in self._views:
            self._views[forest] = _ForestView(forest, self)
        return self._views[forest]

    def _view_of(self, forest: _LinkForest, template: str) -> _ForestView:
        """Return the view of the links of a forest that are instances of a template."""
        return self._view(self._index.forest_of(forest.instance, template))

    def _walk_past(self, step: _Step, first: int) -> _Resolution | None:
        """Return what walks past a changed lookup load, None where templates decide."""
        if step not in self._walks:
            resolution = self._resolved(first)
            dead = _own_walk_end(resolution) == ""
            self._walks[step] = None if dead else resolution
        return self._walks[step]

    def _resolved(self, position: int) -> _Resolution:
        """Return what this manager makes of the name of a shared link."""
        return self._search._resolution(self._index.names[position])


def links_below(home: UnitHome, search: UnitLoader) -> Iterator[tuple[str, str]]:
    """Yield each shared unit that a link below a home pulls in, with its wording."""
    for name, folder in _pulled_in(search, home.links).items():
        loaded = search.loaded_from(name)
        if loaded and not lies_in_unit_directories(home, loaded):
            yield name, f"{folder} below {_home_path(home)}"


def enabled_state(
    unit: str, links: dict[str, str] | None, below_homes: Iterable[str] = ()
) -> str:
    """Say whether a unit is pulled in, or nothing when the tree kept no links."""
    name = unit.rpartition("/")[2]
    folder = (links or {}).get(name) or ", ".join(dict.fromkeys(below_homes))
    return _state(folder, known=links is not None)


def _state(folder: str, *, known: bool) -> str:
    """Word the state of a unit from the folder of the link that pulls it in."""
    if folder:
        return f" This unit is pulled in through {folder}."
    if known:
        return " No .wants link pulls this unit in; something else must start it."
    return ""


def lingering_note(filesystem: PosixImage, name: str) -> str:
    """Say that an account's user manager starts at boot, or nothing."""
    if filesystem.is_file(f"/var/lib/systemd/linger/{name}"):
        return (
            f" Lingering is enabled for {name}, so this user manager starts at boot "
            "without a login."
        )
    return ""


def lies_below(home: UnitHome, search: UnitLoader, sources: list[str]) -> bool:
    """Report whether a listed unit file or a drop-in lies in a home's unit folders."""
    unit_file, *drop_ins = sources
    return (
        lies_in_unit_directories(home, unit_file) and search.lists(unit_file)
    ) or any(lies_in_unit_directories(home, path) for path in drop_ins)
