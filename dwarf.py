from elftools.elf.elffile import ELFFile

TEST_ELF = 'LW5001-RTOS.elf'

def get_member_offset(cu, die, members):
    if not members:
        return 0
    
    type_die = cu.get_DIE_from_refaddr(die.attributes['DW_AT_type'].value)
    if not type_die.has_children:
        return None
    for child in type_die.iter_children():
        child_name = child.attributes['DW_AT_name'].value.decode()
        if child_name == members[0]:
            child_offset = get_member_offset(cu, child, members[1:])
            if child_offset == None:
                return None
            return child.attributes['DW_AT_data_member_location'].value + child_offset
    return None

def get_type(cu, die, members):
    type_die = cu.get_DIE_from_refaddr(die.attributes['DW_AT_type'].value)
    match type_die.tag:
        case 'DW_TAG_base_type':
            if members:
                return "Error"
            return type_die.attributes['DW_AT_name'].value.decode()
        case 'DW_TAG_array_type':
            if members:
                return "Error"
            type_die = cu.get_DIE_from_refaddr(type_die.attributes['DW_AT_type'].value)
            return type_die.attributes['DW_AT_name'].value.decode() + ' array'
        case 'DW_TAG_structure_type':
            if not members:
                result = 'struct '
                result += type_die.attributes['DW_AT_name'].value.decode()
                result += '{ '
                for child in type_die.iter_children():
                    child_name = child.attributes['DW_AT_name'].value.decode()
                    result += child_name + ':'
                    result += get_type(cu, child, members) 
                    result += '; '
                result += '}'
                return result
            else:
                child_found = False
                for child in type_die.iter_children():
                    child_name = child.attributes['DW_AT_name'].value.decode()
                    if child_name == members[0]:
                        child_found = True
                        return get_type(cu, child, members[1:])
                        break
                if not child_found:
                    return "Error!"

with open(TEST_ELF, 'rb') as f:
        elffile = ELFFile(f)
        if not elffile.has_dwarf_info():
            print('File has no DWARF info.')
            exit(1)
        dwarfinfo = elffile.get_dwarf_info()

expr = input("Enter Name: ")
var, members = expr.split('.')[0], expr.split('.')[1:]

for cu in dwarfinfo.iter_CUs():
    for die in cu.iter_DIEs():
        if die.tag == 'DW_TAG_variable':
            if die.attributes['DW_AT_name'].value == var.encode():
                location = die.attributes['DW_AT_location'].value[1:]
                location = int.from_bytes(location, byteorder='little') + get_member_offset(cu, die, members)
                print(f'Location: {hex(location)}')
                print(f'Type: {get_type(cu, die, members)}')
