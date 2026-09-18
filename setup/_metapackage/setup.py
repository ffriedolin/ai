import setuptools

with open('VERSION.txt', 'r') as f:
    version = f.read().strip()

setuptools.setup(
    name="odoo-addons-oca-ai",
    description="Meta package for oca-ai Odoo addons",
    version=version,
    install_requires=[
        'odoo-addon-ai_oca_mcp>=15.0dev,<15.1dev',
        'odoo-addon-ai_tool>=15.0dev,<15.1dev',
    ],
    classifiers=[
        'Programming Language :: Python',
        'Framework :: Odoo',
        'Framework :: Odoo :: 15.0',
    ]
)
